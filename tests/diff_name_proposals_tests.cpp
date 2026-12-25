#include "diff_name_proposals_json.hpp"
#include "create_module.hpp"
#include "diff_name_proposals.hpp"
#include "diff_image_mode.hpp"
#include "diff_project.hpp"
#include "create_module_fixture.hpp"
#include "output_reads.hpp"
#include "diffzilla/query.hpp"
#include "diffzilla/relocation_conversion.hpp"
#include "test_case.hpp"
#include "diff_archive_fixture.hpp"
#include "diff_replica_fixture.hpp"
#include <iostream>
#include <map>

namespace {
using namespace diffzilla;
using namespace create_module_testing;
using diffzilla::test::need;
namespace d = diffzilla::diff;
TEST_CASE(name_review_matches_path_identity_and_excludes_open_object) {
    test::TempDir temporary{"name-review-paths"};
    const auto root=temporary.path(), objects=root/"objects";
    fs::create_directories(objects/"objs");
    std::ofstream(objects/"objs/a.obj")<<"synthetic";
    const auto expected=d::name_review_object_path(objects,root,"objs/a.obj");
    need(expected==d::name_review_object_path(objects,root,"objs\\a.obj"),"Separators changed kept-result identity");
    need(expected==d::name_review_object_path(objects,root,"./objs/a.obj"),"Dot path changed kept-result identity");
    need(expected==d::name_review_object_path(objects,root,"objects/objs/a.obj"),"Project-relative path changed kept-result identity");
    need(expected==d::name_review_object_path(objects,root,(objects/"objs/a.obj").string()),"Open object's absolute identity changed");
#ifdef _WIN32
    need(expected==d::name_review_object_path(objects,root,"OBJS/A.OBJ"),"Windows path case changed kept-result identity");
#endif
}
TEST_CASE(name_review_lists_all_missing_objects_with_a_bounded_note) {
    const std::vector<std::string> names{"a.obj","b.obj","c.obj"};
    const auto note=d::name_review_missing_note("_old",names);
    need(note.find("3 objects were not compared: a.obj, b.obj, c.obj")!=std::string::npos,"An uncompared object disappeared from the note");
    auto many=names;for(int n=0;n<20;++n)many.push_back("extra"+std::to_string(n)+".obj");
    const auto bounded=d::name_review_missing_note("_old",many);
    need(bounded.find("23 objects were not compared")!=std::string::npos&&bounded.find("and 15 more")!=std::string::npos,"The bounded note lost its count");
    need(bounded.find("extra19.obj")==std::string::npos,"The note is unbounded");
}
struct Fixture {
    test::TempDir temp{"name-proposals"};
    Original original{temp.path()};
    fs::path objects = temp.path()/"objects", root = temp.path()/"project";
    PeImage image = parse_pe(original.bytes);
    std::unique_ptr<ProjectEditor> editor;
    d::ImageModeOptions options;
    Fixture() { fs::create_directories(objects); options.rebuilt_root = objects; options.capture_name_proposals = true; }
    void write(std::string name = "yours.obj", std::string renamed = "_new_g", std::string data = "_new_arr", bool miss = false, bool static_data = false) {
        auto text = body({0x55,0x8b,0xec,0xe8,0,0,0,0,0xa1,8,0,0,0,0x5d,0xc3,0xcc,
                          0x33,0xc0,0xc3});
        if (miss) text[1] = std::byte{0x89};
        auto bytes = coff({{".text",text,text_flags,{{4,1,rel32},{9,2,dir32}}},
                           {".data",body({0x10,0,0,0,0x20,0,0,0,0x30,0,0,0,0x40,0,0,0}),data_flags,{}}},
            {{"_f",0,1,external,function_type},{renamed,16,1,external,function_type},{data,0,2,static_data ? static_symbol : external}});
        testing::PdbDiffFixture::write(objects/name, bytes);
    }
    void open() {
        image = parse_pe(original.bytes); original.project.image.sha256 = image.sha256();
        save_project_new(original.project,root); editor = std::make_unique<ProjectEditor>(load_project_snapshot(root));
    }
    ProjectReadView view() { return ProjectReadView::retain(editor->retain_revision()); }
    d::ImageModeReport compare() { return d::image_mode_report(view(),image,options); }
};
std::size_t index(const d::NameProposalPlan& p, std::string_view name) {
    for (std::size_t i=0;i<p.rows.size();++i) if(p.rows[i].proposed==name) return i;
    throw std::runtime_error("Missing proposal for " + std::string(name) + ": " + d::name_proposals_json(p).dump());
}
std::size_t reads = 0;
struct Observe {
    Observe(){reads=0;detail::set_output_read_observer([](auto,const auto&){++reads;});}
    ~Observe(){detail::set_output_read_observer(nullptr);}
};
TEST_CASE(renamed_function_and_data_keep_destinations_and_become_exact) {
    Fixture f; f.write();
    // Ordinary owned records: no distinction by how a module was created.
    auto& p=f.original.project;
    p.modules={{"m","Module","yours.obj","modules/m.toml"}};
    p.contributions={{"code","m",p.sections.front().id,Rva{0x1000},0x20,SectionKind::Code,1}};
    f.original.symbol("f").contribution_id="code"; f.original.symbol("f").size=15;
    f.original.symbol("g").contribution_id="code"; f.original.symbol("g").size=3;
    p.references={{"call","code",Rva{0x1004},RelocationKind::Rel32,"f",16,Rva{0x1010}},
                  {"load","code",Rva{0x1009},RelocationKind::Dir32,"gArr",8,Rva{0x3008}}};
    f.open(); const auto before=f.compare(); const auto& plan=before.name_proposals;
    need(plan.rows.size()==2,"Function and data need proposals");
    const auto function=index(plan,"_new_g"),data=index(plan,"_new_arr");
    need(plan.rows[function].rva==0x1010 && plan.rows[data].rva==0x3000,"A raw object offset established identity");
    const auto doc=nlohmann::json::parse(before.json);
    for(const auto& row:doc.at("symbols")) if(row.at("name")=="_f") {
        need(row.at("strict_percent")==98.33333333333333,"Pin the original function score: "+row.dump());
    }
    const std::array selected{function,data};
    { Observe watch; need(d::apply_names(*f.editor,f.image,plan,selected),"Names did not apply"); need(reads==0,"Apply read an object"); }
    need(std::ranges::find(f.editor->draft().symbols,"g",&ProjectSymbol::id)->name=="_new_g" && std::ranges::find(f.editor->draft().symbols,"gArr",&ProjectSymbol::id)->name=="_new_arr","Names were not changed at their original addresses");
    need(f.editor->draft().references[0].target_id=="g" && f.editor->draft().references[1].target_id=="gArr"
        && f.editor->draft().references[1].addend==8,"A relocation changed destination");
    const auto after=nlohmann::json::parse(f.compare().json);
    for(const auto& row:after.at("symbols")) need(row.at("strict_percent")==100.0 && row.at("pairing_rule")=="exact","Apply must make every row exact by linkage name");
    need(check_project(f.editor->draft(),{},&f.image).empty(),"Check is not clean after apply");
    need(f.editor->undo_labels().size()==1 && f.editor->undo(),"Names must be one undo step");
    need(std::ranges::find(f.editor->draft().symbols,"g",&ProjectSymbol::id)->name=="_g","Undo lost the original name");
}
TEST_CASE(a_name_that_is_not_utf8_does_not_stop_the_comparison) {
    for (const bool locate : {false, true}) {
        Fixture f; f.options.locate = locate; f.write("yours.obj", "\xff" "_g");
        std::erase_if(f.original.project.symbols, [](const auto& symbol) { return symbol.id == "g" || symbol.id == "gArr"; });
        f.open();
        const auto plan = f.compare().name_proposals;
        need(plan.rows[index(plan, "_new_arr")].ticked, "A name that is not UTF-8 stopped another name");
        need(std::ranges::none_of(plan.rows, [](const auto& row) { return row.proposed.front() == '\xff'; })
            && std::ranges::any_of(plan.withheld, [](const auto& text) { return text.find("\\xff_g") != std::string::npos; }), "The name that is not UTF-8 is not explained");
    }
}
TEST_CASE(the_name_of_a_constant_needs_its_contents) {
    const std::string name = "??_C@_0BA@ABCD@some?5text?$AA@";
    for (const bool same : {true, false}) {
        Fixture f; f.write("yours.obj", "_g", name);
        if (!same) f.original.put_word(0x3000, 0x11);
        std::erase_if(f.original.project.symbols, [](const auto& symbol) { return symbol.id == "gArr"; });
        f.open();
        const auto plan = f.compare().name_proposals; const auto& row = plan.rows[index(plan, name)];
        need(row.ticked == same && (same || row.conflict.find("another constant") != std::string::npos), "The contents of a constant did not decide: " + row.conflict);
    }
}
TEST_CASE(a_proved_unnamed_function_is_named_and_its_stored_call_becomes_exact) {
    Fixture f;f.write("yours.obj","_new_g","_gArr");auto& project=f.original.project;
    std::erase_if(project.symbols,[](const auto& symbol){return symbol.id=="g";});
    project.modules={{"m","Module","yours.obj","modules/m.toml"}};
    project.contributions={{"code","m",project.sections.front().id,Rva{0x1000},0x20,SectionKind::Code,1}};
    f.original.symbol("f").contribution_id="code";f.original.symbol("f").size=15;
    project.references={{"call","code",Rva{0x1004},RelocationKind::Rel32,"f",16,Rva{0x1010}},
        {"load","code",Rva{0x1009},RelocationKind::Dir32,"gArr",8,Rva{0x3008}}};
    f.open();const auto before=f.compare();const auto choice=index(before.name_proposals,"_new_g");
    need(!before.name_proposals.rows[choice].current && before.name_proposals.rows[choice].action==d::NameProposal::Action::Name,"The proved address must be a new name");
    const std::array selected{choice};
    {Observe watch;need(d::apply_names(*f.editor,f.image,before.name_proposals,selected) && reads==0,"Naming read an object or changed nothing");}
    const auto named=std::ranges::find(f.editor->draft().symbols,std::string("_new_g"),&ProjectSymbol::name);
    need(named!=f.editor->draft().symbols.end() && named->rva==Rva{0x1010} && named->contribution_id.empty(),"Name must add an ordinary ownerless symbol at the proved address");
    need(f.editor->draft().references[0].target_id==named->id && f.editor->draft().references[0].addend==0,"B9 did not repoint the preceding-symbol call");
    const auto after=nlohmann::json::parse(f.compare().json);
    for(const auto& row:after.at("symbols"))if(row.at("name")=="_f")need(row.at("strict_percent")==100.0 && row.at("state")=="matched","The named call must make the owned function Exact: "+row.dump());
    need(check_project(f.editor->draft(),{},&f.image).empty(),"Check is not clean after naming");
}
// An original without a name in the mapping, and your object with three functions and a variable.
//   0x1100 _big: a call, a variable and many bytes, once in the original
//   0x11a0 and 0x11c0: the code of _twice, two times           0x11e0 _short: 8 bytes
//   0x3180 _count, 4 bytes
struct LocateFixture : Fixture {
    bool other_code = false, other_data = false, is_static = false, unused = false;
    unsigned more = 25; // Instructions of _big that lead nowhere. With fewer of them, another function could have its code.
    static std::vector<std::byte> code(unsigned seed, unsigned extra = 0) {
        // push ebp; mov ebp,esp; mov eax,seed; add eax,[ebp+8]; imul eax,eax,seed+1; call; mov ecx,[data]; add eax,n ...; pop ebp; ret
        auto out = body({0x55, 0x8b, 0xec, 0xb8, seed, 1, 0, 0, 0x03, 0x45, 8, 0x69, 0xc0, seed + 1, 2, 0, 0, 0xe8, 0, 0, 0, 0, 0x8b, 0x0d, 0, 0, 0, 0});
        for (unsigned n = 0; n < extra; ++n) for (const auto b : body({0x05, seed, n, 0, 0})) out.push_back(b);
        for (const auto b : body({0x5d, 0xc3})) out.push_back(b);
        return out;
    }
    void place(std::uint32_t rva, const std::vector<std::byte>& bytes) {
        auto at = parse_pe(original.bytes).file_offset(Rva{rva}, bytes.size()).value();
        for (const auto value : bytes) original.bytes.at(at++) = value;
    }
    void place_code(std::uint32_t rva, unsigned seed, unsigned extra = 0) {
        place(rva, code(seed, extra));
        original.put_word(rva + 18, 0x1040 - (rva + 22));
        original.put_word(rva + 24, original.base() + 0x3180);
    }
    LocateFixture() { options.locate = true; }
    void prepare() {
        for (std::uint32_t at = 0x1100; at < 0x1200; at += 4) original.put_word(at, 0xcccccccc);
        place_code(0x1100, 0x11, more);
        if (other_code) original.put(0x1105, {9});
        for (const auto at : {0x11a0u, 0x11c0u}) place_code(at, 0x33);
        place(0x11e0, body({0x8b, 0x44, 0x24, 4, 0x83, 0xc0, 0x15, 0xc3}));
        original.put_word(0x3180, other_data ? 6 : 5);
        original.project.symbols.clear();
        if (unused) return;
        // Something calls the first of them.
        original.put(0x1020, {0xe8, 0, 0, 0, 0});
        original.put_word(0x1021, 0x1100 - 0x1025);
    }
    void write_object(std::string name = "yours.obj", std::string twice = "_twice") {
        std::vector<std::byte> text = code(0x11, more);
        const auto pad = [&] { while (text.size() % 16) text.push_back(std::byte{0xcc}); };
        pad();
        const auto second = static_cast<std::uint32_t>(text.size());
        for (const auto b : code(0x33)) text.push_back(b);
        pad();
        const auto third = static_cast<std::uint32_t>(text.size());
        for (const auto b : body({0x8b, 0x44, 0x24, 4, 0x83, 0xc0, 0x15, 0xc3})) text.push_back(b);
        std::vector<RawSymbol> symbols{{"_unknown", 0, 0, external, function_type}, {"_count", 0, 2, external},
                                       {"_big", 0, 1, is_static ? static_symbol : external, function_type}, {"_short", third, 1, external, function_type}};
        symbols.push_back({twice, second, 1, external, function_type});
        testing::PdbDiffFixture::write(objects / name, coff({{".text", text, text_flags, {{18, 0, rel32}, {24, 1, dir32}, {second + 18, 0, rel32}, {second + 24, 1, dir32}}},
                                                             {".data", body({5, 0, 0, 0}), data_flags, {}}}, symbols));
    }
    const d::NameProposal& row(const d::NameProposalPlan& plan, std::string_view name) { return plan.rows.at(index(plan, name)); }
};
TEST_CASE(a_function_without_a_name_is_found_by_its_code) {
    LocateFixture f; f.prepare(); f.write_object(); f.open();
    const auto plan = f.compare().name_proposals;
    const auto& big = f.row(plan, "_big");
    need(big.rva == 0x1100 && big.ticked && big.selectable && big.source == d::NameProposal::Source::Code && big.binding == SymbolBinding::External,
         "The only place with the code was not ticked: " + d::name_proposals_json(plan).dump());
    const auto& twice = f.row(plan, "_twice");
    need(!twice.ticked && twice.conflict.find("2 places") != std::string::npos, "A tie was ticked: " + twice.conflict);
    const auto& small = f.row(plan, "_short");
    need(small.rva == 0x11e0 && !small.ticked && small.conflict.find("8 bytes") != std::string::npos, "Too few bytes were ticked: " + small.conflict);
    // The file goes back in as it is.
    const auto file = parse_names_list(d::name_proposals_csv(plan, f.image));
    const auto names = plan_names_list(f.editor->draft(), f.image, file);
    need(names.counts.added == 1, "The names list did not add the one ticked name: " + names_list_report(names));
    f.options.locate = false;
    need(f.compare().name_proposals.rows.empty(), "Names were proposed from code without Locate");
}
TEST_CASE(located_code_is_not_ticked_against_other_evidence) {
    {
        LocateFixture f; f.other_code = true; f.prepare(); f.write_object(); f.open();
        const auto plan = f.compare().name_proposals;
        need(std::ranges::none_of(plan.rows, [](const auto& row) { return row.proposed == "_big" && row.ticked; }), "Different code was ticked");
    }
    {
        LocateFixture f; f.other_data = true; f.prepare(); f.write_object(); f.open();
        const auto plan = f.compare().name_proposals; const auto& row = f.row(plan, "_big");
        need(!row.ticked && row.conflict.find("_count") != std::string::npos, "Data with other contents did not count: " + row.conflict);
    }
    {
        // The mapping has the variable somewhere else, so this is other code with the same bytes.
        LocateFixture f; f.prepare(); f.original.data("count", "_count", 0x31a0, 4); f.write_object(); f.open();
        const auto plan = f.compare().name_proposals;
        need(std::ranges::none_of(plan.rows, [](const auto& row) { return row.proposed == "_big" && row.ticked; }), "A name of the mapping at another address did not count");
    }
    {
        LocateFixture f; f.prepare(); f.original.function("placeholder", "sub_1100", 0x1100); f.write_object(); f.open();
        const auto plan = f.compare().name_proposals; const auto& row = f.row(plan, "_big");
        need(!row.ticked && row.selectable && row.current_name == "sub_1100", "A name of the mapping was replaced without a tick: " + row.conflict);
    }
    {
        // Two definitions of one static are two functions.
        LocateFixture f; f.is_static = true; f.prepare(); f.write_object(); f.write_object("other.obj", "_other"); f.open();
        const auto plan = f.compare().name_proposals; const auto& row = f.row(plan, "_big");
        need(!row.ticked && row.conflict.find("static") != std::string::npos, "A static of two objects was ticked: " + row.conflict);
    }
    // What the mapping has where the code leads.
    const auto refused = [](auto change, std::string_view reason) {
        LocateFixture f; f.prepare(); change(f); f.write_object(); f.open();
        const auto plan = f.compare().name_proposals; const auto& row = f.row(plan, "_big");
        need(!row.ticked && row.conflict.find(reason) != std::string::npos, "The mapping has something else where the code leads: " + row.conflict);
    };
    refused([](auto& f) { f.original.function("other", "_other", 0x1040); }, "it refers to _unknown at 0x401040, and the mapping has _other there");
    refused([](auto& f) { f.original.data("dy", "_dy", 0x3180, 4); }, "it refers to _count at 0x403180, and the mapping has _dy there");
    refused([](auto& f) { f.original.data("wide", "_wide", 0x3170, 0x20); }, "that is inside _wide");
    refused([](auto& f) { f.original.put_word(0x1112, 0x3180 - 0x1116); }, "the original has data there");
    // Your static is at another address.
    LocateFixture f; f.prepare(); f.original.data("own", "_count", 0x31a0, 4, SymbolBinding::Local);
    testing::PdbDiffFixture::write(f.objects / "yours.obj", coff({{".text", f.code(0x11, f.more), text_flags, {{18, 0, rel32}, {24, 1, dir32}}}, {".data", body({5, 0, 0, 0}), data_flags, {}}},
        {{"_unknown", 0, 0, external, function_type}, {"_count", 0, 2, static_symbol}, {"_big", 0, 1, external, function_type}}));
    f.open();
    const auto plan = f.compare().name_proposals; const auto& row = f.row(plan, "_big");
    need(!row.ticked && row.conflict.find("the mapping has it at 0x4031a0") != std::string::npos, "The place of your own static did not count: " + row.conflict);
}
TEST_CASE(located_code_is_ticked_only_when_something_confirms_it) {
    // Another program can have a different function with these bytes.
    LocateFixture f; f.more = 0; f.prepare(); f.write_object(); f.open();
    const auto plan = f.compare().name_proposals; const auto& row = f.row(plan, "_big");
    need(row.rva == 0x1100 && !row.ticked && row.selectable && row.conflict.find("nothing confirms that it is _big: it refers to _unknown at 0x401040") != std::string::npos,
         "A name that nothing confirms was ticked: " + row.conflict);
    // The function behind it in the object has a name in the mapping, and it is behind it in the original too.
    LocateFixture g; g.more = 0; g.prepare(); g.place_code(0x1120, 0x33); g.write_object(); g.original.function("twice", "_twice", 0x1120); g.open();
    const auto next = g.compare().name_proposals; const auto& confirmed = g.row(next, "_big");
    need(confirmed.ticked && confirmed.evidence.front().instruction.find("it is next to _twice, which the mapping has") != std::string::npos,
         "The function next to it did not confirm it: " + d::name_proposals_json(next).dump());
    // Your object calls a function that the original has at another place in it.
    LocateFixture h; h.more = 0; h.prepare(); h.write_object(); h.original.function("twice", "_twice", 0x11c0); h.open();
    need(!h.row(h.compare().name_proposals, "_big").ticked, "A function that is not next to it confirmed it");
}
TEST_CASE(helpers_of_the_compiler_confirm_nothing) {
    // The deleting destructors of two classes, and the array helpers next to them, have the same code in both programs.
    for (const bool helpers : {true, false}) {
        LocateFixture f; f.prepare();
        for (std::uint32_t at = 0x1100; at < 0x1200; at += 4) f.original.put_word(at, 0xcccccccc);
        const std::array<const char*, 3> names = helpers ? std::array{"??_H@YGXPAXIHP6EX0@Z@Z", "??_I@YGXPAXIHP6EX0@Z@Z", "??_EConflict@@UAEPAXI@Z"}
                                                         : std::array{"_first", "_second", "_third"};
        std::vector<std::byte> text;
        std::vector<RawSymbol> symbols{{"_unknown", 0, 0, external, function_type}, {"_count", 0, 2, external}};
        std::vector<std::array<std::uint32_t, 3>> relocations;
        for (unsigned n = 0; n < 3; ++n) {
            f.place_code(0x1100 + 0x50 * n, 0x21 + n, 8);
            while (text.size() < 0x50 * n) text.push_back(std::byte{0xcc});
            const auto one = f.code(0x21 + n, 8);
            text.insert(text.end(), one.begin(), one.end());
            relocations.push_back({0x50 * n + 18, 0, rel32});
            relocations.push_back({0x50 * n + 24, 1, dir32});
            symbols.push_back({names[n], 0x50 * n, 1, external, function_type});
        }
        testing::PdbDiffFixture::write(f.objects / "yours.obj", coff({{".text", text, text_flags, relocations}, {".data", body({5, 0, 0, 0}), data_flags, {}}}, symbols));
        f.open();
        const auto plan = f.compare().name_proposals;
        for (const auto* name : names)
            need(f.row(plan, name).ticked == !helpers, std::string(name) + (helpers ? " was ticked" : " was not ticked: " + f.row(plan, name).conflict));
    }
}
TEST_CASE(functions_of_the_object_on_both_sides_confirm_the_place) {
    // The mapping has _before and _after around the place, and the object has them in this order or not.
    for (const bool in_order : {true, false}) {
        LocateFixture f; f.more = 0; f.prepare();
        f.original.function("before", "_before", 0x1080); f.original.function("after", "_after", 0x1190);
        const auto text = f.code(0x11);
        const auto small = body({0x33, 0xc0, 0xc3});
        testing::PdbDiffFixture::write(f.objects / "yours.obj", coff({{".text", small, text_flags, {}}, {".text", text, text_flags, {{18, 0, rel32}, {24, 1, dir32}}}, {".text", small, text_flags, {}}, {".data", body({5, 0, 0, 0}), data_flags, {}}},
            {{"_unknown", 0, 0, external, function_type}, {"_count", 0, 4, external}, {"_before", 0, 1, external, function_type},
             {"_big", 0, 2, external, function_type}, {in_order ? "_after" : "_different", 0, 3, external, function_type}}));
        f.open();
        const auto plan = f.compare().name_proposals; const auto& row = f.row(plan, "_big");
        need(row.ticked == in_order, "The order in the object did not decide: " + row.conflict);
        if (in_order) need(row.evidence.front().instruction.find("the mapping has _before before it and _after after it") != std::string::npos, "The evidence is wrong: " + row.evidence.front().instruction);
        else need(row.conflict.find("The nearest function of its object is _before at 0x401080, before it.") != std::string::npos, "The functions around the place are missing: " + row.conflict);
    }
}
TEST_CASE(a_variable_needs_a_relocation_to_its_start_or_its_contents) {
    enum class Case { Start, Part, Contents, Mapped };
    for (const auto kind : {Case::Start, Case::Part, Case::Contents, Case::Mapped}) {
        LocateFixture f; f.prepare(); f.original.function("big", "_big", 0x1100);
        const unsigned addend = kind == Case::Start ? 0 : 8;
        f.original.put_word(0x1100 + 24, f.original.base() + 0x3180 + addend);
        const auto contents = body({1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16});
        const auto zeros = body({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0});
        if (kind == Case::Contents) f.place(0x3180, contents);
        if (kind == Case::Mapped) f.original.data("data", "dword_403180", 0x3180, 4);
        auto text = f.code(0x11, f.more); text[24] = std::byte(addend);
        testing::PdbDiffFixture::write(f.objects / "yours.obj", coff({{".text", text, text_flags, {{18, 0, rel32}, {24, 1, dir32}}},
                                                                      {".data", kind == Case::Contents ? contents : zeros, data_flags, {}}},
            {{"_unknown", 0, 0, external, function_type}, {"_options", 0, 2, external}, {"_big", 0, 1, external, function_type}}));
        f.open();
        const auto plan = f.compare().name_proposals; const auto& row = f.row(plan, "_options");
        need(row.rva == 0x3180 && row.ticked == (kind != Case::Part) && row.selectable, "The start of a variable was judged wrongly: " + row.conflict);
        if (kind == Case::Part) need(row.conflict.find("only parts of _options") != std::string::npos, "The reason is wrong: " + row.conflict);
    }
}
TEST_CASE(a_function_that_the_mapping_has_elsewhere_is_the_reason) {
    LocateFixture f; f.prepare(); f.original.data("count", "_count", 0x31a0, 4); f.write_object(); f.open();
    const auto plan = f.compare().name_proposals; const auto& row = f.row(plan, "_big");
    need(row.rva == 0x1100 && !row.ticked && row.selectable
        && row.conflict.starts_with("The code of _big is the same, but it refers to _count at 0x403180, and the mapping has that at 0x4031a0."), "The reason is wrong: " + row.conflict);
}
TEST_CASE(one_name_at_one_address_is_one_row) {
    LocateFixture f; f.prepare(); f.write_object(); f.write_object("other.obj"); f.open();
    const auto plan = f.compare().name_proposals;
    std::set<std::pair<std::string, std::uint32_t>> places;
    for (const auto& row : plan.rows) need(places.emplace(row.proposed, row.rva).second, row.proposed + " has two rows for one address");
    need(f.row(plan, "_short").objects.size() == 2, "The row does not list both objects");
}
TEST_CASE(the_file_says_what_confirmed_a_ticked_name) {
    LocateFixture f; f.prepare(); f.write_object(); f.open();
    const auto first = f.compare().name_proposals;
    need(d::name_proposals_csv(first, f.image).find("bytes are the same without the relocations") != std::string::npos, "A name found by code has no reason");
    LocateFixture g; g.prepare(); g.original.function("big", "_big", 0x1100); g.write_object(); g.open();
    const auto second = g.compare().name_proposals;
    need(g.row(second, "_count").ticked && d::name_proposals_csv(second, g.image).find("A relocation of _big, which matches, leads here") != std::string::npos,
         "A name found by a relocation has no reason: " + d::name_proposals_csv(second, g.image));
}
TEST_CASE(a_static_that_the_names_list_skips_is_not_ticked) {
    // Relocations of two other modules lead to the function, so an object can't have it as a static.
    for (const unsigned modules : {1u, 2u}) {
        LocateFixture f; f.is_static = true; f.prepare();
        auto& p = f.original.project;
        p.modules = {{"a", "A", "yours.obj", "modules/a.toml"}, {"b", "B", "b.obj", "modules/b.toml"}};
        p.contributions = {{"ca", "a", p.sections.front().id, Rva{0x1010}, 0x10, SectionKind::Code, 1}, {"cb", "b", p.sections.front().id, Rva{0x1020}, 0x10, SectionKind::Code, 1}};
        f.original.function("fa", "_fa", 0x1010); f.original.function("fb", "_fb", 0x1020);
        f.original.symbol("fa").contribution_id = "ca"; f.original.symbol("fb").contribution_id = "cb";
        f.original.put(0x1010, {0xe8, 0, 0, 0, 0}); f.original.put_word(0x1011, 0x1100 - 0x1015);
        p.references = {{"ra", "ca", Rva{0x1011}, RelocationKind::Rel32, "", 0, Rva{0x1100}}};
        if (modules == 2) p.references.push_back({"rb", "cb", Rva{0x1021}, RelocationKind::Rel32, "", 0, Rva{0x1100}});
        f.write_object(); f.open();
        const auto plan = f.compare().name_proposals; const auto& row = f.row(plan, "_big");
        need(row.ticked == (modules == 1), "The tick is wrong: " + row.conflict);
        if (modules == 2) need(row.conflict.find("relocations of 2 modules lead to _big") != std::string::npos, "The reason is wrong: " + row.conflict);
        const auto names = plan_names_list(f.editor->draft(), f.image, parse_names_list(d::name_proposals_csv(plan, f.image)));
        need(names.counts.added == (modules == 1 ? 1u : 0u), "The names list decides otherwise: " + names_list_report(names));
    }
}
// The original has the static initializers of three objects at 0x1100, 0x1110 and 0x1120. Their code is the same: they give the
// address of a variable of their object to _build. Each is in front of a function that only its object has. The startup
// code finds them in a list at 0x31c0.
struct InitializerFixture : Fixture {
    static constexpr const char* name = "W?.fn_init$n()v";
    static constexpr const char* letters = "abc";
    std::uint32_t variable = 0x3100; // Of the object a. The others follow.
    InitializerFixture()
    {
        options.locate = true;
        auto& p = original.project;
        p.symbols.clear();
        p.toolchain = "watcom10.6";
        p.schema_version = 3;
        p.required_features["toolchain"] = 2;
        original.function("build", "_build", 0x1010);
        for (std::uint32_t at = 0x1100; at < 0x1200; at += 4) original.put_word(at, 0x90909090);
        for (unsigned n = 0; n < 3; ++n) {
            const auto at = 0x1100 + 0x10 * n;
            original.put(at, {0xb8, 0, 0, 0, 0, 0xe9, 0, 0, 0, 0, 0x90, 0x90, 0x31, 0xc0, 0xc3, 0x90});
            original.put_word(at + 1, original.base() + 0x3100 + 0x10 * n);
            original.put_word(at + 6, 0x1010 - (at + 10));
            original.put(0x31c0 + 6 * n, {0, 0x40});
            original.put_word(0x31c2 + 6 * n, original.base() + at);
        }
        // The base relocations of the list and of the code.
        std::vector<std::byte> table;
        const auto block = [&](std::uint32_t page, std::initializer_list<unsigned> fields) {
            const auto at = table.size();
            table.resize(at + 8 + 2 * fields.size());
            testing::put32(table, at, page);
            testing::put32(table, at + 4, static_cast<std::uint32_t>(table.size() - at));
            auto entry = at + 8;
            for (const auto field : fields) { testing::put16(table, entry, static_cast<std::uint16_t>(field ? 0x3000 | field : 0)); entry += 2; }
        };
        block(0x1000, {0x101, 0x111, 0x121, 0});
        block(0x3000, {0x1c2, 0x1c8, 0x1ce, 0});
        std::ranges::copy(table, original.bytes.begin() + testing::synthetic_at(0x2100));
        testing::put32(original.bytes, testing::SyntheticPe::directories + 5 * 8, 0x2100);
        testing::put32(original.bytes, testing::SyntheticPe::directories + 5 * 8 + 4, static_cast<std::uint32_t>(table.size()));
    }
    // `gap` more bytes are between the initializer and the function behind it. Without `listed`, no list has the initializer.
    struct Variable {
        std::uint32_t flags = 0; // Of its section, such as COMDAT.
        std::uint8_t binding = external;
        std::string second;      // Another name for it, or any other variable.
        std::uint32_t distance = 0; // From the second one to it.
    };
    void object(unsigned n, unsigned gap = 0, bool listed = true, std::uint8_t binding = static_symbol) { object(n, gap, listed, binding, Variable{}); }
    void object(unsigned n, unsigned gap, bool listed, std::uint8_t binding, const Variable& variable)
    {
        auto text = body({0xb8, 0, 0, 0, 0, 0xe9, 0, 0, 0, 0, 0x90, 0x90});
        text.resize(text.size() + gap, std::byte{0x90});
        const auto behind = static_cast<std::uint32_t>(text.size());
        for (const auto byte : {0x31, 0xc0, 0xc3}) text.push_back(static_cast<std::byte>(byte));
        const std::string own(1, letters[n]);
        std::vector<testing::codeview::RawSymbol> symbols{{"_own_" + own, variable.distance, 2, variable.binding}, {"_build", 0, 0, external, function_type}, {name, 0, 1, binding, function_type},
            {"_behind_" + own, behind, 1, external, function_type}};
        if (!variable.second.empty()) symbols.push_back({variable.second, 0, 2, external});
        testing::PdbDiffFixture::write(objects / (own + ".obj"), coff({{".text", text, text_flags, {{1, 0, dir32}, {6, 1, rel32}}}, {".data", std::vector<std::byte>(variable.distance + 4), data_flags | variable.flags, {}},
            {listed ? "XI" : "other", body({0, 0x40, 0, 0, 0, 0}), data_flags, {{2, 2, dir32}}}},
            symbols));
    }
    void behind(unsigned n) { const std::string own(1, letters[n]); original.function(("behind" + own).c_str(), ("_behind_" + own).c_str(), 0x110c + 0x10 * n); }
    static const d::NameProposal* at(const d::NameProposalPlan& plan, std::uint32_t rva)
    {
        const auto found = std::ranges::find_if(plan.rows, [&](const auto& row) { return row.rva == rva && row.proposed == name; });
        return found == plan.rows.end() ? nullptr : &*found;
    }
    nlohmann::json row(const d::ImageModeReport& report, char object)
    {
        const auto json = nlohmann::json::parse(report.json);
        for (const auto& row : json.at("symbols"))
            if (row.at("name") == name && row.at("input") == std::string(1, object) + ".obj") return row;
        throw std::runtime_error("The report has no initializer of the object");
    }
    // The mapping has no name for the variable of the object, which is the only difference.
    static bool own(const nlohmann::json& row) { return row.at("difference_summary") == "1 difference: 1 name"; }
    void apply(const d::ImageModeReport& report)
    {
        const auto list = plan_names_list(editor->draft(), image, parse_names_list(d::name_proposals_csv(report.name_proposals, image)));
        need(apply_names_list(*editor, list, "Use a names list"), "The names list changed nothing: " + names_list_report(list));
    }
};
TEST_CASE(every_object_gets_its_own_static_initializer)
{
    InitializerFixture f;
    for (unsigned n = 0; n < 3; ++n) f.object(n);
    f.behind(0); f.behind(1);
    f.open();
    const auto first = f.compare();
    for (const auto rva : {0x1100u, 0x1110u}) {
        const auto* row = f.at(first.name_proposals, rva);
        need(row && row->ticked && row->binding == SymbolBinding::Local && row->objects.size() == 1
            && row->objects.front().path.ends_with(rva == 0x1100 ? "a.obj" : "b.obj"), "An initializer has no name of its own: " + d::name_proposals_json(first.name_proposals).dump());
        need(row->evidence.front().instruction.find("which none of the other objects that were read defines, is as far behind it as in the object") != std::string::npos, "The reason is missing");
    }
    // Nothing shows whose the third is: the mapping lacks the function behind it.
    const auto* open = f.at(first.name_proposals, 0x1120);
    need(!open || !open->ticked, "An initializer that nothing tells from the others is ticked");
    f.apply(first);
    need(std::ranges::count(f.editor->draft().symbols, std::string(f.name), &ProjectSymbol::name) == 2, "The mapping does not have both");
    need(check_project(f.editor->draft(), {}, &f.image).empty(), "Two initializers are a problem in the mapping");

    const auto second = f.compare();
    for (const char object : {'a', 'b'}) {
        const auto row = f.row(second, object);
        const auto symbol = std::ranges::find_if(f.editor->draft().symbols, [&](const auto& s) { return s.name == f.name && s.rva == Rva{object == 'a' ? 0x1100u : 0x1110u}; });
        need(InitializerFixture::own(row) && row.at("symbol_id") == symbol->id, "An object is not compared with its own initializer: " + row.dump());
    }
    need(f.row(second, 'c').at("state") == "unpaired", "An object is compared with the initializer of another one: " + f.row(second, 'c').dump());

    // The mapping gets the last name later.
    f.editor->apply("Add _behind_c", [](Project& p) { p.symbols.push_back({"behindc", "_behind_c", {}, {}, Rva{0x112c}, SymbolBinding::External, SymbolKind::Function}); });
    const auto third = f.compare();
    need(f.at(third.name_proposals, 0x1120) && f.at(third.name_proposals, 0x1120)->ticked, "The mapping can't have a third initializer: " + d::name_proposals_json(third.name_proposals).dump());
    f.apply(third);
    need(InitializerFixture::own(f.row(f.compare(), 'c')), "The third initializer is not compared");
}
TEST_CASE(an_initializer_without_a_module_is_compared_after_another_one_got_its_module)
{
    InitializerFixture f;
    for (unsigned n = 0; n < 3; ++n) { f.object(n); f.behind(n); }
    f.open();
    f.apply(f.compare());
    auto p = f.editor->draft();
    const auto owned = std::ranges::find_if(p.symbols, [&](const auto& s) { return s.name == f.name && s.rva == Rva{0x1100}; });
    p.modules = {{"a", "A", "a.obj", "modules/a.toml"}};
    p.contributions = {{"ca", "a", p.sections.front().id, Rva{0x1100}, 12, SectionKind::Code, 1}};
    owned->contribution_id = "ca";
    derive_format_state(p);
    fs::remove_all(f.root); save_project_new(p, f.root); f.editor = std::make_unique<ProjectEditor>(load_project_snapshot(f.root));
    const auto report = f.compare();
    need(f.row(report, 'a').at("module_id") == "a", "The initializer lost its module: " + f.row(report, 'a').dump());
    for (const char object : {'a', 'b', 'c'}) need(InitializerFixture::own(f.row(report, object)), "An initializer is not compared: " + f.row(report, object).dump());
}
TEST_CASE(a_static_initializer_needs_evidence_of_its_place)
{
    const auto row = [](auto&& change, unsigned gap = 0, bool listed = true, std::uint8_t binding = static_symbol) {
        InitializerFixture f;
        f.object(0, gap, listed, binding); f.object(1); f.behind(0); f.behind(1);
        change(f);
        f.open();
        const auto plan = f.compare().name_proposals;
        const auto* found = f.at(plan, 0x1100);
        return found ? std::optional(*found) : std::nullopt;
    };
    const auto usual = [](auto&) {};
    need(row(usual)->ticked, "The initializer is not ticked");
    const auto away = row(usual, 4);
    need(away && !away->ticked && away->selectable && away->conflict.find("neither the mapping nor the startup code has another one between it and _behind_a at 0x40110c, which follows the initializer in the object. The code is the same, but the distance is not.") != std::string::npos,
         "Another distance is no reason: " + (away ? away->conflict : std::string("no row")));
    const auto changed = row([](auto& f) { f.original.put(0x1105, {0xe8}); });
    need(changed && !changed->ticked && changed->conflict.find("The code is not the same.") != std::string::npos, "Changed code is no reason");
    const auto other = row([](auto& f) { f.original.data("own", "_own_a", 0x3180, 4); });
    need(other && !other->ticked, "A variable that the mapping has elsewhere is no reason");
    const auto confirmed = row([](auto& f) { f.original.data("own", "_own_a", 0x3100, 4); });
    need(confirmed && confirmed->ticked, "The object's own variable is a reason against it");
    const auto unlisted = row(usual, 0, false);
    need(!unlisted || !unlisted->ticked, "A function that no startup list of the object has is ticked");
    const auto unused = row([](auto& f) { f.original.put(0x31c6, {1}); });
    need(!unused || !unused->ticked, "Two records are a list");
    const auto microsoft = row([](auto& f) { f.original.project.toolchain = "msvc6"; f.original.project.required_features["toolchain"] = 1; });
    need(!microsoft || !microsoft->ticked, "Another compiler has Watcom's initializers");
}
// An object of the original can be missing or out of date, so what several objects can define shows nothing.
TEST_CASE(a_variable_shows_whose_an_initializer_is_only_if_one_object_can_define_it)
{
    const auto row = [](const InitializerFixture::Variable& a, const InitializerFixture::Variable& b, auto&& change) {
        InitializerFixture f;
        f.object(0, 0, true, static_symbol, a); f.object(1, 0, true, static_symbol, b);
        f.original.data("own", "_own_a", 0x3100, 4);
        change(f);
        f.open();
        const auto plan = f.compare().name_proposals;
        const auto* found = f.at(plan, 0x1100);
        return found ? std::optional(*found) : std::nullopt;
    };
    const auto usual = [](auto&) {};
    const auto own = row({}, {}, usual);
    need(own && own->ticked && own->evidence.front().instruction.find("it uses a variable that none of the other objects that were read defines") != std::string::npos, "The object's own variable shows nothing");
    const auto inlined = row({.flags = 0x1000}, {}, usual);
    need(!inlined || !inlined->ticked, "Any object can have the same COMDAT");
    const auto twice = row({}, {.second = "_own_a"}, usual);
    need(!twice || !twice->ticked, "Two objects define the variable");
}
// Code that nothing else has shows no more than that. The object that it is from can be missing.
TEST_CASE(long_code_alone_does_not_show_whose_an_initializer_is)
{
    InitializerFixture f;
    f.object(1);
    auto code = body({0xb8, 0, 0, 0, 0});
    for (unsigned n = 0; n < 70; ++n) for (const auto byte : body({0x8b, 0xc1})) code.push_back(byte);
    code.push_back(std::byte{0xc3});
    auto at = parse_pe(f.original.bytes).file_offset(Rva{0x1160}, code.size()).value();
    for (const auto byte : code) f.original.bytes.at(at++) = byte;
    f.original.put_word(0x1161, f.original.base() + 0x3100);
    f.original.put_word(0x31c2, f.original.base() + 0x1160);
    testing::PdbDiffFixture::write(f.objects / "a.obj", coff({{".text", code, text_flags, {{1, 0, dir32}}}, {"XI", body({0, 0x40, 0, 0, 0, 0}), data_flags, {{2, 1, dir32}}}},
        {{"_elsewhere", 0, 0, external}, {f.name, 0, 1, static_symbol, function_type}}));
    f.open();
    const auto plan = f.compare().name_proposals;
    const auto* found = f.at(plan, 0x1160);
    need(found && !found->ticked && found->selectable && found->conflict.find("an object that is missing here or is out of date") != std::string::npos, "The row doesn't say what is open: " + d::name_proposals_json(plan).dump());
}
TEST_CASE(a_symbol_at_the_address_of_another_one_speaks_against_an_initializer)
{
    const auto ticked = [](const InitializerFixture::Variable& a, const char* name, bool alias = false) {
        InitializerFixture f;
        f.object(0, 0, true, static_symbol, a); f.object(1); f.behind(0); f.behind(1);
        if (name) f.original.data("else", name, 0x3100, 4);
        if (alias) {
            f.original.project.extra_tables.push_back({"sources.csv", {"id", "label", "sha256", "records"}, {{"list", "a list", std::string(64, 'b'), "1"}}});
            f.original.project.extra_tables.push_back({"aliases/idrange-00000000-100000000.csv", {"id", "symbol", "name", "source", "record"}, {{"second", "else", "_own_a", "list", "1"}}});
        }
        f.open();
        const auto plan = f.compare().name_proposals;
        const auto* found = f.at(plan, 0x1100);
        return found && found->ticked;
    };
    need(ticked({}, nullptr), "The initializer is not ticked");
    need(!ticked({}, "_else"), "The original uses another variable there");
    need(!ticked({.binding = static_symbol}, "_else"), "The original uses another variable there, not the object's static");
    need(ticked({.second = "_else"}, "_else"), "The object has both names for the variable");
    need(ticked({}, "_else", true), "The mapping has both names for the variable");
}
// Every object with a static of a class calls that class's constructor.
TEST_CASE(a_constructor_that_one_object_defines_does_not_show_whose_an_initializer_is)
{
    InitializerFixture f;
    f.original.function("ctor", "_ctor", 0x1020);
    f.original.put(0x1020, {0x31, 0xc0, 0xc3});
    f.original.put_word(0x1106, 0x1020 - 0x110a);
    // The object b is missing. The original has its initializer, which a's is the same as.
    testing::PdbDiffFixture::write(f.objects / "a.obj", coff({{".text", body({0x31, 0xc0, 0xc3, 0x90, 0xb8, 0, 0, 0, 0, 0xe9, 0, 0, 0, 0, 0x90, 0x90}), text_flags, {{5, 0, dir32}, {10, 1, rel32}}},
        {".data", body({0, 0, 0, 0}), data_flags, {}}, {"XI", body({0, 0x40, 0, 0, 0, 0}), data_flags, {{2, 2, dir32}}}},
        {{"_mine", 0, 2, static_symbol}, {"_ctor", 0, 1, external, function_type}, {f.name, 4, 1, static_symbol, function_type}}));
    f.open();
    const auto plan = f.compare().name_proposals;
    const auto* found = f.at(plan, 0x1100);
    need(found && !found->ticked && found->selectable, "The constructor's object is taken for the one of the initializer: " + d::name_proposals_json(plan).dump());
}
// The original's address is inside a larger variable, so your object's own small one isn't there.
TEST_CASE(a_place_inside_another_symbol_speaks_against_an_initializer)
{
    const auto ticked = [](std::optional<std::uint64_t> size, const InitializerFixture::Variable& a) {
        InitializerFixture f;
        f.object(0, 0, true, static_symbol, a); f.object(1); f.behind(0); f.behind(1);
        f.original.data("large", "_large", 0x30fc, 12);
        f.original.symbol("large").size = size;
        f.open();
        const auto plan = f.compare().name_proposals;
        const auto* found = f.at(plan, 0x1100);
        return found && found->ticked;
    };
    need(!ticked(12, {}), "The original uses a part of another variable");
    need(ticked(4, {}), "The other variable ends in front of it");
    need(ticked({}, {}), "Nothing says how large the other variable is");
    need(ticked(12, {.second = "_large", .distance = 4}), "The object uses a part of the same variable");
    need(!ticked(12, {.second = "_large", .distance = 8}), "The object uses another part of that variable");
}
// Accepting a row that wasn't ticked adds a name. It doesn't show that the initializer is this object's.
TEST_CASE(an_unproven_initializer_is_compared_but_nothing_follows_from_it)
{
    for (const unsigned gap : {0u, 4u}) {
        InitializerFixture f;
        f.options.capture_create_module = true;
        f.object(0, gap); f.object(1); f.behind(0); f.behind(1);
        f.original.function("init", f.name, 0x1100);
        f.original.symbol("init").binding = SymbolBinding::Local;
        f.open();
        const auto report = f.compare();
        const auto row = f.row(report, 'a');
        const bool named = std::ranges::any_of(report.name_proposals.rows, [](const auto& r) { return r.proposed == "_own_a"; });
        const auto plan = d::plan_create_module(f.view(), f.image, report.inputs);
        const auto text = plan.preview().dump();
        const bool offered = std::ranges::any_of(plan.preview().at("objects"), [](const auto& object) {
            return object.contains("symbols") && std::ranges::any_of(object.at("symbols"), [](const auto& s) { return s.value("symbol", "") == "init"; }); });
        if (!gap) {
            need(row.at("symbol_id") == "init" && row.at("analysis_complete") == true && named && offered, "The proven initializer is not used: " + row.dump() + text);
            continue;
        }
        need(row.at("symbol_id") == "init" && row.at("state") == "incomplete" && row.at("effective_state") == "incomplete" && row.at("analysis_complete") == false,
             "An initializer that nothing proves counts: " + row.dump());
        need(row.at("diagnostics").dump().find("nothing shows yet that it is the static initializer of this object") != std::string::npos, "The row doesn't say why: " + row.dump());
        need(!named, "Names are taken from an initializer that nothing proves");
        need(!offered && text.find("\"initializer-unproven\"") != std::string::npos, "Create module takes an initializer that nothing proves: " + text);
    }
}
// Without a name behind it, the function seems to go on to the next name.
TEST_CASE(create_module_takes_the_part_of_an_initializer_that_fits)
{
    const auto plan = [](InitializerFixture& f, std::uint32_t rva) {
        f.options.capture_create_module = true;
        f.original.data("own", "_own_a", 0x3100, 4);
        f.original.function("init", f.name, rva);
        f.original.symbol("init").binding = SymbolBinding::Local;
        f.open();
        const auto report = f.compare();
        return d::plan_create_module(f.view(), f.image, report.inputs);
    };
    InitializerFixture ends;
    ends.object(0);
    const auto offered = plan(ends, 0x1100);
    need(d::apply_create_module(*ends.editor, ends.image, offered), "Create module takes no proven initializer: " + offered.preview().dump());
    const auto owned = std::ranges::find(ends.editor->draft().symbols, "init", &ProjectSymbol::id)->contribution_id;
    const auto allocation = std::ranges::find(ends.editor->draft().contributions, owned, &Contribution::id);
    need(allocation != ends.editor->draft().contributions.end() && allocation->size == 10, "The allocation also has the function behind the initializer");

    // The initializer runs into the constructor, which is another version in the object.
    InitializerFixture runs;
    auto at = parse_pe(runs.original.bytes).file_offset(Rva{0x1160}, 12).value();
    for (const auto byte : body({0xb8, 0, 0, 0, 0, 0xc7, 0, 6, 0, 0, 0, 0xc3})) runs.original.bytes.at(at++) = byte;
    runs.original.put_word(0x1161, runs.original.base() + 0x3100);
    runs.original.put_word(0x31c2, runs.original.base() + 0x1160);
    testing::PdbDiffFixture::write(runs.objects / "a.obj", coff({{".text", body({0xb8, 0, 0, 0, 0, 0xc7, 0, 5, 0, 0, 0, 0xc3}), text_flags, {{1, 0, dir32}}},
        {".data", body({0, 0, 0, 0}), data_flags, {}}, {"XI", body({0, 0x40, 0, 0, 0, 0}), data_flags, {{2, 1, dir32}}}},
        {{"_own_a", 0, 2, external}, {runs.name, 0, 1, static_symbol, function_type}, {"_ctor", 5, 1, external, function_type}}));
    const auto left = plan(runs, 0x1160).preview();
    need(left.dump().find("\"initializer-runs-on\"") != std::string::npos, "The constructor without a name counts as a part of the initializer: " + left.dump());
}
TEST_CASE(a_single_initializer_does_not_pair_by_its_name_alone)
{
    InitializerFixture f;
    f.object(0);
    // The mapping has the one of another object, and the variable of this object somewhere else.
    f.original.function("init", f.name, 0x1110);
    f.original.symbol("init").binding = SymbolBinding::Local;
    f.original.data("own", "_own_a", 0x3180, 4);
    f.open();
    const auto row = f.row(f.compare(), 'a');
    need(row.at("state") == "unpaired" && row.at("diagnostics").dump().find("nothing shows yet which one in the original is this object's") != std::string::npos,
         "The name alone pairs it: " + row.dump());
}
TEST_CASE(a_names_list_has_one_static_initializer_for_an_object)
{
    InitializerFixture f; f.object(0); f.object(1); f.open();
    const auto counts = [&](std::string_view rows) {
        const std::string header = "address,name,kind,binding,objects\n";
        return plan_names_list(f.editor->draft(), f.image, parse_names_list(header + std::string(rows))).counts.added;
    };
    const auto row = [&](std::string_view address, std::string_view name, std::string_view binding, const char* object) {
        std::string objects;
        if (object) {
            const auto path = f.objects / object;
            const auto text = nlohmann::json::array({{{"path", path.generic_string()}, {"size", std::to_string(fs::file_size(path))},
                {"time", std::to_string(fs::last_write_time(path).time_since_epoch().count())}}}).dump();
            for (const char c : text) objects += c == '"' ? std::string("\"\"") : std::string(1, c);
            objects = '"' + objects + '"';
        }
        return std::string(address) + ',' + std::string(name) + ",function," + std::string(binding) + ',' + objects + '\n';
    };
    const auto a = row("0x401100", f.name, "local", "a.obj");
    need(counts(a) == 1, "One initializer is not accepted");
    need(counts(a + row("0x401110", f.name, "local", "b.obj")) == 2, "Two objects can't have one each");
    need(counts(a + row("0x401110", f.name, "local", "a.obj")) == 0, "One object has two");
    need(counts(a + row("0x401110", f.name, "external", "b.obj")) == 0, "One of them is external");
    need(counts(a + row("0x401110", f.name, "local", nullptr)) == 0, "A row without an object is accepted");
    need(counts(row("0x401100", "_count", "local", "a.obj") + row("0x401110", "_count", "local", "b.obj")) == 0, "Another static is accepted twice");
}
TEST_CASE(a_disagreement_about_one_address_unticks_every_side) {
    // Two of three functions that are alike put _shared at one address, and the third puts it at another.
    LocateFixture f; f.original.project.symbols.clear();
    for (std::uint32_t at = 0x1040; at < 0x1200; at += 4) f.original.put_word(at, 0xcccccccc);
    const std::array<const char*, 3> names{"_one", "_two", "_right"};
    for (unsigned n = 0; n < 3; ++n) {
        const auto rva = 0x1040 + 0x90 * n;
        auto text = f.code(0x21 + n, 22);
        f.place(rva, text);
        f.original.put_word(rva + 18, 0x1010 - (rva + 22));
        f.original.put_word(rva + 24, f.original.base() + (n == 2 ? 0x3190 : 0x3180));
        testing::PdbDiffFixture::write(f.objects / (std::string(names[n]) + ".obj"), coff({{".text", text, text_flags, {{18, 0, rel32}, {24, 1, dir32}}}},
            {{"_unknown", 0, 0, external, function_type}, {"_shared", 0, 0, external}, {names[n], 0, 1, external, function_type}}));
    }
    f.open();
    const auto plan = f.compare().name_proposals;
    for (const auto* name : names) {
        const auto& row = f.row(plan, name);
        need(!row.ticked && row.conflict.find("_shared") != std::string::npos, std::string(name) + " was ticked: " + row.conflict);
    }
}
TEST_CASE(located_code_needs_a_sign_that_a_function_starts_there) {
    const auto ticked = [](std::initializer_list<unsigned> before, std::initializer_list<unsigned> jump) {
        LocateFixture f; f.unused = true; f.prepare();
        f.original.put(0x10ff, before);
        f.original.put(0x1020, jump);
        f.write_object(); f.open();
        const auto plan = f.compare().name_proposals; const auto& row = f.row(plan, "_big");
        need(row.ticked == row.conflict.empty() && (row.ticked || row.conflict.find("nothing shows that a function starts here") != std::string::npos),
             "The reason is wrong: " + row.conflict);
        return row.ticked;
    };
    const std::initializer_list<unsigned> none{0xccu}, jump{0xe9u, 0xdbu, 0u, 0u, 0u}, call{0xe8u, 0xdbu, 0u, 0u, 0u};
    need(ticked({0xcc}, none) && ticked({0xc3}, none), "The end of the function before it did not count");
    need(!ticked({0x6f}, none), "Code in front of the place did not count");
    need(!ticked({0xc3}, jump), "A jump from the function before it did not count");
    // Without base relocations, only its value shows that this is an entry of a jump table.
    need(!ticked({0xc3}, {0x00u, 0x11u, 0x40u, 0x00u}), "An address in the code did not count");
    need(ticked({0xc3}, call) && ticked({0x6f}, call), "A call did not count");
}
TEST_CASE(a_located_static_goes_into_the_mapping_as_one) {
    LocateFixture f; f.is_static = true; f.prepare(); f.write_object(); f.open();
    const auto plan = f.compare().name_proposals;
    const auto choice = index(plan, "_big");
    need(plan.rows[choice].ticked && plan.rows[choice].binding == SymbolBinding::Local, "A static was not proposed as one: " + plan.rows[choice].conflict);
    const auto csv = d::name_proposals_csv(plan, f.image);
    need(csv.find(",name-2,") != std::string::npos, "An older build would add the static as an external name");
    const std::array selected{choice};
    d::apply_names(*f.editor, f.image, plan, selected);
    const auto added = std::ranges::find(f.editor->draft().symbols, "_big", &ProjectSymbol::name);
    need(added != f.editor->draft().symbols.end() && added->binding == SymbolBinding::Local, "The static became external");
    const auto next = f.compare();
    const auto& variable = f.row(next.name_proposals, "_count");
    need(variable.rva == 0x3180 && variable.ticked && variable.binding == SymbolBinding::External, "The next round does not go on from the static: " + d::name_proposals_json(next.name_proposals).dump());
}
TEST_CASE(a_second_name_comes_from_one_place_in_an_object) {
    LocateFixture f; f.prepare(); f.original.function("big", "_big", 0x1100);
    auto text = f.code(0x11, f.more);
    testing::PdbDiffFixture::write(f.objects / "yours.obj", coff({{".text", text, text_flags, {{18, 0, rel32}, {24, 1, dir32}}}, {".data", body({5, 0, 0, 0}), data_flags, {}}},
        {{"_unknown", 0, 0, external, function_type}, {"_count", 0, 2, external}, {"_big", 0, 1, external, function_type}, {"_alias", 0, 1, external, function_type}}));
    f.open();
    const auto plan = f.compare().name_proposals; const auto choice = index(plan, "_alias");
    need(plan.rows[choice].ticked && plan.rows[choice].second_name_of == "_big", "The second name was not proposed: " + d::name_proposals_json(plan).dump());
    const std::array selected{choice};
    d::apply_names(*f.editor, f.image, plan, selected);
    const auto next = f.compare().name_proposals;
    need(std::ranges::none_of(next.rows, [](const auto& row) { return row.proposed == "_alias" || row.proposed == "_big"; }), "A recorded second name is proposed again: " + d::name_proposals_json(next).dump());
}
TEST_CASE(sparse_selected_names_keep_provenance_for_only_the_reviewed_rows) {
    Fixture f; auto& project = f.original.project;
    std::erase_if(project.symbols, [](const auto& symbol) { return symbol.id == "g"; });
    project.modules = {{"m", "Module", "yours.obj", "modules/m.toml"}};
    project.contributions = {{"code", "m", project.sections.front().id, Rva{0x1000}, 0x20, SectionKind::Code, 1}};
    f.original.symbol("f").contribution_id = "code"; f.original.symbol("f").size = 15;
    project.references = {{"call", "code", Rva{0x1004}, RelocationKind::Rel32, "f", 16, Rva{0x1010}},
        {"load", "code", Rva{0x1009}, RelocationKind::Dir32, "gArr", 8, Rva{0x3008}}};
    f.open();
    const std::vector<d::NameProposal> rows{
        {.rva = 0x1040, .proposed = "_unselected_function", .kind = SymbolKind::Function},
        {.rva = 0x3000, .proposed = "_renamed_array", .kind = SymbolKind::Data},
        {.rva = 0x3100, .proposed = "_unselected_data", .kind = SymbolKind::Data},
        {.rva = 0x1010, .proposed = "_named_function", .kind = SymbolKind::Function}};
    const auto review = d::plan_name_proposals(f.view(), f.image, rows);
    const auto find = [&](std::string_view name) -> const ProjectSymbol* {
        const auto& symbols = f.editor->draft().symbols;
        const auto found = std::ranges::find(symbols, name, &ProjectSymbol::name);
        return found == symbols.end() ? nullptr : &*found;
    };
    const std::array<std::size_t, 1> single{3};
    const std::array<std::size_t, 2> ordered{1, 3};
    const std::array<std::size_t, 3> repeated{3, 1, 3};
    Observe watch;
    const auto one = d::selected_names(f.editor->draft(), f.image, review, single);
    const auto two = d::selected_names(f.editor->draft(), f.image, review, ordered);
    need(d::apply_names(*f.editor, f.image, review, single), "The selected nonfirst name did not apply");
    const auto* named = find("_named_function");
    need(named && named->provenance == one.source_id + ":1" && one.lines == 1, "One selected row must be source line 1");
    need(f.editor->draft().references.front().target_id == named->id && f.editor->draft().references.front().addend == 0,
         "The selected addition did not retarget its call");
    need(find("_gArr") && !find("_unselected_function") && !find("_unselected_data"), "The single selection changed another row");
    need(f.editor->undo() && !f.editor->is_dirty(), "Undo must remove the new name, source and rebinding together");
    const auto mixed = d::selected_names(f.editor->draft(), f.image, review, repeated);
    need(mixed.file_sha256 == two.file_sha256 && mixed.source_id == two.source_id && mixed.source_id != one.source_id,
         "One selected set must have one source regardless of order or repeated indices");
    need(mixed.lines == 2 && mixed.entries.size() == 2 && mixed.counts.added == 1 && mixed.counts.renamed == 1 && mixed.counts.rebound == 1,
         "The sparse review did not keep two selected rows and their changes");
    need(d::apply_names(*f.editor, f.image, review, repeated), "The sparse selection did not apply");
    named = find("_named_function");
    need(named && named->provenance == mixed.source_id + ":2", "The second selected row must be source line 2 after the rename");
    need(find("_renamed_array") && find("_renamed_array")->id == "gArr" && !find("_unselected_function") && !find("_unselected_data"),
         "Sparse Apply did not limit changes to the reviewed rows");
    need(f.editor->draft().references.front().target_id == named->id && f.editor->draft().references.back().target_id == "gArr",
         "Sparse Apply changed the wrong relocation targets");
    const auto sources = std::ranges::find(f.editor->draft().extra_tables, "sources.csv", &CsvDocument::path);
    need(sources != f.editor->draft().extra_tables.end() && sources->rows.size() == 1 &&
         sources->rows.front() == std::vector<std::string>{mixed.source_id, "names list Apply names", mixed.file_sha256, "2"},
         "The stored source did not describe the two selected rows");
    need(!d::apply_names(*f.editor, f.image, review, ordered), "Reusing the old review must not apply any other names");
    const auto refreshed = d::plan_name_proposals(f.view(), f.image, rows);
    need(!d::apply_names(*f.editor, f.image, refreshed, {}), "An empty selection must not apply any remaining names");
    need(f.editor->undo_labels().size() == 1 && f.editor->undo() && !f.editor->is_dirty(), "The sparse selection must be one undo step");
    need(d::apply_names(*f.editor, f.image, review, ordered) && find("_named_function")->provenance == mixed.source_id + ":2",
         "Repeating an undone selection must reuse the same source and line");
    need(reads == 0, "Apply names read compiler outputs");
}
TEST_CASE(compact_synthetic_source_does_not_reuse_legacy_record_numbers) {
    Fixture f; f.open();
    const auto review = d::plan_name_proposals(f.view(), f.image, {
        {.rva = 0x1040, .proposed = "_unselected", .kind = SymbolKind::Function},
        {.rva = 0x3100, .proposed = "_added_a"},
        {.rva = 0x3110, .proposed = "_added_b"},
        {.rva = 0x3000, .proposed = "_renamed_array"}}, d::NameMappingGuard::SessionGeneration);
    const std::array<std::size_t, 3> selected{1, 2, 3};
    const std::array<std::size_t, 4> repeated{3, 1, 2, 1};
    const auto legacy_content = std::to_string(f.image.image_base() + 0x3100) + ":8:_added_a\n"
        + std::to_string(f.image.image_base() + 0x3110) + ":8:_added_b\n"
        + std::to_string(f.image.image_base() + 0x3000) + ":14:_renamed_array\n";
    const auto legacy_hash = sha256(sha256(legacy_content) + review.digest);
    const auto legacy_id = derived_id(f.image.sha256(), "source", "names-list:" + legacy_hash);
    const std::vector<std::string> legacy_source{legacy_id, "names list Apply names", legacy_hash, "3"};
    auto legacy = d::selected_names(f.editor->draft(), f.image, review, selected);
    legacy.source_id = legacy_id;
    legacy.file_sha256 = legacy_hash;
    for (auto& entry : legacy.entries) ++entry.line;
    need(apply_names_list(*f.editor, legacy, "Apply legacy review", nullptr, &f.image), "Legacy records 2 and 3 must be valid");
    need(f.editor->apply("Move two previously named symbols", [](Project& draft) {
        for (auto& symbol : draft.symbols) {
            if (symbol.name == "_added_a") { symbol.name = "_moved_a"; symbol.rva = Rva{0x3120}; }
            if (symbol.name == "_added_b") { symbol.name = "_moved_b"; symbol.rva = Rva{0x3130}; }
            if (symbol.id == "gArr") symbol.name = "_gArr";
        }
    }), "Could not prepare the legacy source for reuse");

    Observe watch;
    const auto compact = d::selected_names(f.editor->draft(), f.image, review, selected);
    const auto permuted = d::selected_names(f.editor->draft(), f.image, review, repeated);
    need(compact.source_id != legacy_id && compact.file_sha256 != legacy_hash, "Compact records reused the legacy source identity");
    need(permuted.source_id == compact.source_id && permuted.file_sha256 == compact.file_sha256,
         "Permuting or repeating selection indices changed the new source identity");
    need(d::apply_names(*f.editor, f.image, review, repeated), "Compact records could not coexist with the legacy source");
    const auto& draft = f.editor->draft();
    const auto sources = std::ranges::find(draft.extra_tables, "sources.csv", &CsvDocument::path);
    need(sources != draft.extra_tables.end() && sources->rows.size() == 2 && sources->rows.front() == legacy_source,
         "Apply rewrote the old source record");
    const auto provenance = [&](std::string_view label) {
        const auto symbol = std::ranges::find(draft.symbols, label, &ProjectSymbol::name);
        return symbol == draft.symbols.end() ? std::string{} : symbol->provenance;
    };
    need(provenance("_moved_a") == legacy_id + ":2" && provenance("_moved_b") == legacy_id + ":3",
         "Apply changed prior provenance");
    need(provenance("_added_a") == compact.source_id + ":1" && provenance("_added_b") == compact.source_id + ":2",
         "New additions did not use compact provenance");
    need(!d::apply_names(*f.editor, f.image, review, selected) && reads == 0, "Repeating Apply changed the mapping or read an output");
}
TEST_CASE(a_new_name_must_not_shorten_another_compared_symbol) {
    Fixture f;f.original.symbol("gArr").size.reset();f.original.data("after-arr","_after_arr",0x3010,4);
    const auto text=body({0x55,0x8b,0xec,0xe8,0,0,0,0,0xa1,0,0,0,0,0x5d,0xc3,0xcc,0x33,0xc0,0xc3});
    const auto object=coff({{".text",text,text_flags,{{4,1,rel32},{9,3,dir32}}},
        {".data",body({0x10,0,0,0,0x20,0,0,0,0x30,0,0,0,0x40,0,0,0}),data_flags,{}}},
        {{"_f",0,1,external,function_type},{"_g",16,1,external,function_type},{"_gArr",0,2,external},{"_element",0,0,external}});
    testing::PdbDiffFixture::write(f.objects/"yours.obj",object);f.open();const auto before=f.compare();
    const auto before_rows=nlohmann::json::parse(before.json).at("symbols");
    bool exact_bytes=false;for(const auto& row:before_rows)if(row.at("name")=="_gArr")exact_bytes=row.at("strict_percent")==100.0;
    need(exact_bytes,"The old data row must start at 100");
    const auto choice=index(before.name_proposals,"_element");
    need(!before.name_proposals.rows[choice].selectable,"A name inside a compared symbol would lower that row's score");
}
TEST_CASE(conflicting_objects_need_one_ticked_name) {
    Fixture f; f.write();f.write("other.obj","_other_g");
    auto& config=f.original.project.diff_configuration;
    config=with_diff_pair(config,"object:"+(f.objects/"yours.obj").generic_string(),"f","_f");
    config=with_diff_pair(config,"object:"+(f.objects/"other.obj").generic_string(),"f","_f");
    f.open();const auto plan=f.compare().name_proposals;
    const auto a=index(plan,"_new_g"),b=index(plan,"_other_g");
    need(!plan.rows[a].ticked && !plan.rows[b].ticked && !plan.rows[a].conflict.empty(),"Both alternatives must be shown unticked");
    const std::array both{a,b};need(!d::apply_names(*f.editor,f.image,plan,both),"Two names for one address applied");
    const std::array one{b};need(d::apply_names(*f.editor,f.image,plan,one),"Ticking one alternative must work");
}
TEST_CASE(a_name_still_used_by_compared_code_is_not_applied) {
    Fixture f;f.write();f.write("old.obj","_g","_gArr");
    auto& config=f.original.project.diff_configuration;
    config=with_diff_pair(config,"object:"+(f.objects/"yours.obj").generic_string(),"f","_f");
    config=with_diff_pair(config,"object:"+(f.objects/"old.obj").generic_string(),"f","_f");
    f.open();const auto plan=f.compare().name_proposals;const auto selected=index(plan,"_new_g");
    need(!plan.rows[selected].ticked && !plan.rows[selected].selectable,"A name still used by exact code must be blocked");
    const std::array selection{selected};
    need(!d::apply_names(*f.editor,f.image,plan,selection),"Apply made an existing exact row worse");
    need(plan.rows[selected].conflict.ends_with("Rebuild that object with _new_g and compare every object again."),"The reason lost its advice");
    // Nobody rebuilds a library: its object has the other name.
    std::vector<std::byte> archive;
    for(const char c:std::string_view("!<arch>\n"))archive.push_back(std::byte(c));
    testing::archive_append(archive,"old.obj/",read_binary(f.objects/"old.obj"));
    fs::remove(f.objects/"old.obj");testing::PdbDiffFixture::write(f.objects/"old.LIB",archive);
    const auto library=f.compare().name_proposals;const auto& row=library.rows[index(library,"_new_g")];
    need(!row.selectable && row.conflict.find("Rebuild")==std::string::npos && row.conflict.find("from a library")!=std::string::npos,
        "The reason tells you to rebuild a library: "+row.conflict);
}
TEST_CASE(paired_data_relocations_block_a_name_that_would_make_them_worse) {
    Fixture f;f.write();f.original.data("table","_table",0x3100,4);
    f.original.put_word(0x3100,f.original.base()+0x1010);
    const auto object=coff({{".data",body({0,0,0,0}),data_flags,{{0,1,dir32}}}},
        {{"_table",0,1,external},{"_g",0,0,external,function_type}});
    testing::PdbDiffFixture::write(f.objects/"table.obj",object);f.open();
    const auto before=f.compare();const auto rows=nlohmann::json::parse(before.json).at("symbols");
    bool exact=false;for(const auto& row:rows)if(row.at("name")=="_table")exact=row.at("strict_percent")==100.0;
    need(exact,"The original data relocation must start at 100");
    const auto selected=index(before.name_proposals,"_new_g");
    need(!before.name_proposals.rows[selected].selectable,"Applying the name would make an exact data relocation worse");
    const std::array chosen{selected};need(!d::apply_names(*f.editor,f.image,before.name_proposals,chosen),"The protected data relocation lost its name");
}
TEST_CASE(used_name_refuses_only_that_row) {
    Fixture f;f.write();f.original.data("taken","_new_g",0x3100,4);f.open();const auto plan=f.compare().name_proposals;
    const auto a=index(plan,"_new_g"),b=index(plan,"_new_arr");
    need(!plan.rows[a].ticked && plan.rows[a].conflict.find("another address")!=std::string::npos,"The clash has no plain reason");
    const std::array selected{a,b}; const auto applied=d::selected_names(f.editor->draft(),f.image,plan,selected);
    need(applied.counts.renamed==1 && applied.counts.skipped==1,"A clash refused unrelated names");
    need(d::apply_names(*f.editor,f.image,plan,selected),"A refused name prevented the other name from applying");
    need(std::ranges::find(f.editor->draft().symbols,"gArr",&ProjectSymbol::id)->name=="_new_arr"
        && std::ranges::find(f.editor->draft().symbols,"g",&ProjectSymbol::id)->name=="_g","The clash changed the wrong symbol");
}
TEST_CASE(moved_object_refuses_retained_proposals_without_reads) {
    Fixture f;f.write();f.open();const auto plan=f.compare().name_proposals;
    const auto csv = parse_names_list(d::name_proposals_csv(plan, f.image));
    Observe watch;
    const auto review = review_names_list(f.editor->draft(), f.image, csv);
    const auto candidate = std::ranges::find(review.entries, "_new_g", &NamesListEntry::name);
    need(candidate != review.entries.end() && candidate->replacement_available && review.counts.renamed == 0,
         "Exported proposal metadata selected a replacement without review");
    need(candidate->reason == "Existing name left unchanged unless you select this replacement.", "A certain replacement has another reason");
    auto unsure = plan;
    unsure.rows[index(plan, "_new_g")].ticked = false;
    unsure.rows[index(plan, "_new_g")].conflict = "Only its code shows this.";
    const auto open = review_names_list(f.editor->draft(), f.image, parse_names_list(d::name_proposals_csv(unsure, f.image)));
    const auto shown = std::ranges::find(open.entries, "_new_g", &NamesListEntry::name);
    need(shown->replacement_available && shown->reason.ends_with(" Only its code shows this."), "The review doesn't say why a replacement is not certain");
    fs::rename(f.objects/"yours.obj",f.objects/"moved.obj");const std::array selected{index(plan,"_new_g")};
    const auto stale = review_names_list(f.editor->draft(), f.image, csv);
    const auto refused = std::ranges::find(stale.entries, "_new_g", &NamesListEntry::name);
    need(stale.digest != review.digest && refused != stale.entries.end() && !refused->replacement_available
         && refused->reason.find("yours.obj changed or moved") != std::string::npos,
         "A changed comparison stamp did not invalidate the CSV replacement review");
    const auto applied=d::selected_names(f.editor->draft(),f.image,plan,selected);
    need(applied.empty() && applied.entries[0].reason.find("yours.obj changed or moved")!=std::string::npos && applied.entries[0].reason.find("_new_g")!=std::string::npos,"A moved object needs a refusal and next step");
    need(!d::apply_names(*f.editor,f.image,plan,selected) && reads==0,"Stale apply read the object or changed the mapping");
}
TEST_CASE(names_list_replacement_preserves_unowned_alias_reference_resolution) {
    Fixture f;
    auto& project = f.original.project;
    const auto make_alias = [](std::string id, std::string symbol, std::string name) {
        return std::vector<std::string>{std::move(id), std::move(symbol), std::move(name), "observations", "1"};
    };
    project.extra_tables.push_back({"sources.csv", {"id", "label", "sha256", "records"},
                                    {{"observations", "Synthetic names", f.image.sha256(), "1"}}});
    project.extra_tables.push_back({"aliases/idrange-00000000-100000000.csv", {"id", "symbol", "name", "source", "record"},
        {make_alias("alias-target", "gArr", "rebuilt_data"), make_alias("alias-self", "t", "own_name"),
         make_alias("alias-shared-target", "gArr", "shared_name"), make_alias("alias-shared-self", "t", "shared_name")}});
    f.open();
    const auto resolves = [&](const char* name, std::string_view id, std::optional<std::uint64_t> address) {
        d::SymbolInput input;
        d::Reference field;
        field.target_name = name;
        input.references.push_back(field);
        d::resolve_reference_addresses(input, f.view());
        const auto& resolved = input.references.front();
        need(resolved.native_target == id && resolved.target_address == address, std::string("Unexpected reference resolution: ") + name);
    };
    const std::array<std::size_t, 1> line{1};
    const auto review = [&](std::string name) {
        return review_names_list(f.editor->draft(), f.image, parse_names_list("0x403020," + name + "\n"));
    };
    Observe watch;
    resolves("rebuilt_data", "gArr", 0x403000);
    resolves("shared_name", "", std::nullopt);
    for (const auto* name : {"rebuilt_data", "shared_name"}) {
        const auto plan = review(name);
        need(plan.empty() && !plan.entries[0].replacement_available && plan.entries[0].reason.find("observed alias") != std::string::npos,
             "A replacement could take an unowned symbol's observed alias");
        bool refused = false;
        try { (void)apply_names_list(*f.editor, select_names_list_replacements(plan, line), "Unsafe alias replacement", nullptr, &f.image); }
        catch (const ValidationError&) { refused = true; }
        need(refused && !f.editor->is_dirty() && f.editor->undo_labels().empty(), "Refusing an alias changed the mapping");
    }
    resolves("rebuilt_data", "gArr", 0x403000);
    resolves("shared_name", "", std::nullopt);
    resolves("own_name", "t", 0x403020);
    const auto safe = select_names_list_replacements(review("own_name"), line);
    need(apply_names_list(*f.editor, safe, "Promote own alias", nullptr, &f.image), "A self-only alias could not become the current name");
    resolves("own_name", "t", 0x403020);
    resolves("rebuilt_data", "gArr", 0x403000);
    resolves("shared_name", "", std::nullopt);
    need(reads == 0, "Resolving or promoting an observed alias read compiler output");
}
TEST_CASE(near_miss_never_proposes) {
    Fixture f; f.write("yours.obj","_new_g","_new_arr",true);f.open();
    need(f.compare().name_proposals.rows.empty(),"Similar instructions must not prove a name");
    Fixture other;
    testing::PdbDiffFixture::write(other.objects/"yours.obj",coff({{".text",body({0x55,0x8b,0xec,0xe8,0,0,0,0,0xa1,8,0,0,0,0x5b,0xc3,0xcc,0x33,0xc0,0xc3}),
        text_flags,{{4,1,rel32},{9,2,dir32}}},{".data",body({0x10,0,0,0,0x20,0,0,0,0x30,0,0,0,0x40,0,0,0}),data_flags,{}}},
        {{"_f",0,1,external,function_type},{"_new_g",16,1,external,function_type},{"_new_arr",0,2,external}}));other.open();
    const auto differs=other.compare().name_proposals;
    need(differs.rows.empty() && differs.withheld.size()==1 && differs.withheld[0].ends_with("Matching code for _f still differs from the original with the "
        "names of your object, so no name is taken from it. Compare it to see the difference."),
        "The reason for a function that differs is wrong: "+(differs.withheld.empty() ? std::string("none") : differs.withheld[0]));
    Fixture storage;
    const auto text=body({0x55,0x8b,0xec,0xe8,0,0,0,0,0xa1,8,0,0,0,0x5d,0xc3,0xcc,0x33,0xc0,0xc3});
    const auto object=coff({{".text",text,text_flags,{{4,1,rel32},{9,2,dir32}}},
        {".data",body({0x10,0,0,0,0x20,0,0,0,0x30,0,0,0,0x40,0,0,0,0,0,0,0}),data_flags,{}}},
        {{"_f",0,1,external,function_type},{"_new_g",16,2,external},{"_gArr",0,2,external},{"_tail",16,1,external,function_type}});
    testing::PdbDiffFixture::write(storage.objects/"yours.obj",object);storage.open();
    const auto withheld=storage.compare();
    need(withheld.name_proposals.rows.empty(),"A storage difference must not be hidden by proof normalization");
    need(withheld.json.find("storage")!=std::string::npos && withheld.json.find("name_proposals_reason")!=std::string::npos,"A withheld function has no storage explanation");
}
TEST_CASE(numbered_names_skipped_string_linkage_names_kept) {
    Fixture f;f.write("yours.obj","$SG12","??_C@raw");f.open();const auto plan=f.compare().name_proposals;
    need(plan.rows.size()==1 && plan.rows[0].proposed=="??_C@raw","Only numbered names must be skipped");
}
TEST_CASE(reviewed_pair_and_masks_keep_their_symbol_identity) {
    Fixture f;f.write();
    auto& p=f.original.project;
    p.diff_configuration=with_diff_pair(p.diff_configuration,"object:"+(f.objects/"yours.obj").generic_string(),"g","_new_g");
    DiffMask mask;mask.id="mask-g";mask.unit="object:"+(f.objects/"yours.obj").generic_string();mask.symbol="g";
    mask.image_sha256=f.image.sha256();mask.note="Reviewed bytes";mask.offset=0;mask.size=1;mask.side=DiffMaskSide::Target;
    p.diff_configuration=with_diff_mask(p.diff_configuration,mask);
    f.open();const auto plan=f.compare().name_proposals;const std::array selected{index(plan,"_new_g")};
    need(d::apply_names(*f.editor,f.image,plan,selected),"A reviewed pair prevented the rename");
    const auto& config=f.editor->draft().diff_configuration;
    need(config.pairs().size()==1 && config.pairs()[0].target=="g" && config.pairs()[0].base_symbol=="_new_g"
        && config.masks().size()==1 && config.masks()[0].symbol=="g","The rename stranded a pair or mask");
    need(check_project(f.editor->draft(),{},&f.image).empty(),"A decision became unused after rename");
}
TEST_CASE(two_original_statics_are_renamed_by_the_proved_address) {
    Fixture f;f.write("yours.obj","_new_g","_new_arr",false,true);f.original.symbol("gArr").name="_dup";f.original.symbol("gArr").binding=SymbolBinding::Local;
    f.original.symbol("dup-2").name="_other_static";
    f.original.symbol("g").display_name="_new_g";f.open();
    const auto plan=f.compare().name_proposals;const std::array selected{index(plan,"_new_arr"),index(plan,"_new_g")};
    need(plan.rows[selected[0]].current==std::optional<StableId>{"gArr"},"A duplicate static name established identity");
    need(d::apply_names(*f.editor,f.image,plan,selected),"A proved duplicate static could not be renamed");
    std::size_t copies=0;for(const auto& s:f.editor->draft().symbols)if(s.name=="_dup")++copies;
    need(copies==1,"Renaming one of two statics renamed the other copy");
    need(std::ranges::find(f.editor->draft().symbols,"g",&ProjectSymbol::id)->name=="_new_g","A display name substituted for the linkage name");
}
TEST_CASE(a_reviewed_pair_using_the_old_name_is_named_in_the_refusal) {
    Fixture f;f.write();auto& config=f.original.project.diff_configuration;
    config=with_diff_pair(config,"object:"+(f.objects/"yours.obj").generic_string(),"g","_g");
    const auto pair=config.pairs()[0].id;f.open();const auto plan=f.compare().name_proposals;
    const auto choice=index(plan,"_new_g");
    need(!plan.rows[choice].selectable && plan.rows[choice].conflict.find(pair)==std::string::npos && plan.rows[choice].conflict.find("yours.obj")!=std::string::npos
        && plan.rows[choice].conflict.find("_g")!=std::string::npos,"The unused reviewed pair must be identified before rename");
    const std::array selected{choice};need(!d::apply_names(*f.editor,f.image,plan,selected),"Rename stranded a reviewed pair");
}
TEST_CASE(a_proposed_name_with_another_reviewed_target_is_left_alone) {
    Fixture f;f.write();f.original.project.diff_configuration=with_diff_pair(f.original.project.diff_configuration,
        "object:"+(f.objects/"yours.obj").generic_string(),"h","_new_g");f.open();const auto plan=f.compare().name_proposals;
    const auto row=index(plan,"_new_g");
    need(!plan.rows[row].selectable && plan.rows[row].conflict.find("_h")!=std::string::npos
        && plan.rows[row].conflict.find("yours.obj")!=std::string::npos,"A new name hid another symbol's reviewed target");
    const std::array selected{row,index(plan,"_new_arr")};
    need(d::apply_names(*f.editor,f.image,plan,selected),"An unrelated name was not applied");
    need(std::ranges::find(f.editor->draft().symbols,"g",&ProjectSymbol::id)->name=="_g","The refused name was applied");
}
TEST_CASE(a_session_only_plan_cannot_be_exported_without_a_mapping_guard) {
    Fixture f;f.write();f.open();auto plan=f.compare().name_proposals;plan.mapping_guard.clear();
    bool refused=false;try{(void)d::name_proposals_csv(plan,f.image);}catch(const ValidationError& error){
        refused=std::string(error.what())=="Compare again in image mode before exporting name proposals.";
    }
    need(refused,"An exported proposal lost the mapping guard");
}
TEST_CASE(csv_preserves_refusals_and_every_object_stamp) {
    Fixture f;f.write();f.write("second.obj");
    for(const auto* object:{"yours.obj","second.obj"})f.original.project.diff_configuration=with_diff_pair(f.original.project.diff_configuration,"object:"+(f.objects/object).generic_string(),"f","_f");
    f.open();auto plan=f.compare().name_proposals;
    const auto a=index(plan,"_new_g");plan.rows[a].selectable=false;plan.rows[a].ticked=false;plan.rows[a].conflict="_g is still used by _f in second.obj. Rebuild second.obj and compare every object again.";
    auto file=parse_names_list(d::name_proposals_csv(plan,f.image));for(auto& row:file.rows)row.ticked=true;
    const auto refused=plan_names_list(f.editor->draft(),f.image,file,{},nullptr,true);
    need(refused.counts.renamed==1 && refused.counts.skipped==1 && refused.entries[a].reason==plan.rows[a].conflict,"CSV lost its selectable flag or reason");
    plan.rows[a].selectable=true;plan.rows[a].conflict.clear();plan.rows[a].ticked=true;
    const auto csv=d::name_proposals_csv(plan,f.image);fs::rename(f.objects/"second.obj",f.objects/"moved.obj");
    file=parse_names_list(csv);const auto stale=plan_names_list(f.editor->draft(),f.image,file,{},nullptr,true);
    need(stale.empty() && stale.counts.skipped==2,"CSV lost the second object's stamp");
}
TEST_CASE(all_compared_objects_guard_the_retained_and_csv_proposals) {
    for(const bool added:{false,true}) {
        Fixture f;f.write();const auto extra=coff({{".data",body({0x77,0,0,0}),data_flags,{}}},{{"_after",0,1,external}});
        testing::PdbDiffFixture::write(f.objects/"other.obj",extra);f.open();const auto plan=f.compare().name_proposals;
        need(plan.rows.size()==2,"An unrelated object must not withhold valid proposals");
        const auto csv=d::name_proposals_csv(plan,f.image);
        if(added)testing::PdbDiffFixture::write(f.objects/"added.obj",extra);
        else fs::rename(f.objects/"other.obj",f.objects/"moved.obj");
        const std::array selected{index(plan,"_new_g"),index(plan,"_new_arr")};Observe observe;
        const auto retained=d::selected_names(f.editor->draft(),f.image,plan,selected);
        const auto imported=plan_names_list(f.editor->draft(),f.image,parse_names_list(csv),{},nullptr,true);
        need(retained.empty() && imported.empty() && retained.counts.skipped==2 && imported.counts.skipped==2,
            "A compared object outside the proposal's evidence lost its guard");
        need(retained.entries[0].reason.find(added?"added.obj":"other.obj")!=std::string::npos && reads==0,
            "A comparison guard did not name its changed object or read an object");
    }
}
TEST_CASE(a_mapping_edit_cannot_reuse_the_old_comparison_score_guards) {
    Fixture f;f.write();const auto code=body({0x55,0x8b,0xec,0xe8,0,0,0,0,0xa1,8,0,0,0,0x5d,0xc3});
    const auto object=coff({{".text",code,text_flags,{{4,1,rel32},{9,2,dir32}}}},
        {{"_alternate",0,1,external,function_type},{"_g",0,0,external,function_type},{"_gArr",0,0,external}});
    testing::PdbDiffFixture::write(f.objects/"other.obj",object);f.open();const auto plan=f.compare().name_proposals;
    const auto row=index(plan,"_new_g");need(plan.rows[row].selectable,"The unrelated unpaired row must not block a valid proposal");
    const auto csv=d::name_proposals_csv(plan,f.image);
    f.editor->apply("Review the other function",[&](Project& project){project.diff_configuration=with_diff_pair(project.diff_configuration,
        "object:"+(f.objects/"other.obj").generic_string(),"f","_alternate");});
    const auto before=nlohmann::json::parse(f.compare().json);bool exact=false;
    for(const auto& compared:before.at("symbols"))if(compared.at("input")=="other.obj" && compared.at("name")=="_alternate")exact=compared.at("strict_percent")==100.0;
    need(exact,"The mapping edit must make the other object's old-name use Exact");
    const std::array selected{row};Observe observe;
    const auto retained=d::selected_names(f.editor->draft(),f.image,plan,selected);
    const auto imported=plan_names_list(f.editor->draft(),f.image,parse_names_list(csv),{},nullptr,true);
    need(retained.empty() && imported.empty() && retained.entries[0].reason.find("mapping changed")!=std::string::npos && reads==0,
        "A mapping edit reused score guards that would now make another row worse");
}
TEST_CASE(a_zero_initialised_static_in_merged_data_keeps_name_proposals) {
    Fixture f;auto& project=f.original.project;project.modules={{"m","Module","yours.obj","modules/m.toml"}};
    project.contributions={{"code","m",project.sections.front().id,Rva{0x1000},0x20,SectionKind::Code,1},
        {"bss","m",project.sections.back().id,Rva{0x3000},16,SectionKind::Bss,4}};
    f.original.symbol("f").contribution_id="code";f.original.symbol("f").size=15;
    f.original.symbol("g").contribution_id="code";f.original.symbol("g").size=3;
    f.original.symbol("gArr").contribution_id="bss";f.original.symbol("gArr").binding=SymbolBinding::Local;
    project.references={{"call","code",Rva{0x1004},RelocationKind::Rel32,"g",0,Rva{0x1010}},
        {"load","code",Rva{0x1009},RelocationKind::Dir32,"gArr",8,Rva{0x3008}}};
    for(unsigned n=0;n<16;n+=4)f.original.put_word(0x3000+n,0);
    const auto code=body({0x55,0x8b,0xec,0xe8,0,0,0,0,0xa1,8,0,0,0,0x5d,0xc3,0xcc,0x33,0xc0,0xc3});
    Section text{"code",".text",Rva{},1,SectionKind::Code,InitializedData{code}};
    Section bss{"bss",".bss",Rva{0x3000},4,SectionKind::Bss,UninitializedData{16}};
    const auto bytes=emit_coff(ExportPlan({text,bss},{{"f","_f",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},15},
        {"g","_new_g",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",16},3},
        {"data","_gArr",SymbolBinding::Local,SymbolKind::Data,DefinedSymbol{"bss",0},{}}},
        {{"call","code",4,RelocationKind::Rel32,"g",0},{"load","code",9,RelocationKind::Dir32,"data",8}}));
    testing::PdbDiffFixture::write(f.objects/"yours.obj",bytes.bytes);f.open();
    need(index(f.compare().name_proposals,"_new_g")<2,"Merged BSS hid the unrelated callee rename");
}
TEST_CASE(a_name_inside_a_sized_original_symbol_is_left_alone) {
    Fixture f;const auto code=body({0x55,0x8b,0xec,0xe8,0,0,0,0,0xa1,0,0,0,0,0x5d,0xc3,0xcc,0x33,0xc0,0xc3});
    const auto object=coff({{".text",code,text_flags,{{4,1,rel32},{9,2,dir32}}},{".data",std::vector<std::byte>(16),data_flags,{}}},
        {{"_f",0,1,external,function_type},{"_new_g",16,1,external,function_type},{"_new_arr",0,2,external}});
    testing::PdbDiffFixture::write(f.objects/"yours.obj",object);f.open();const auto plan=f.compare().name_proposals;
    const auto row=index(plan,"_new_arr");need(plan.rows[row].rva==0x3008 && !plan.rows[row].selectable
        && plan.rows[row].conflict.find("inside _gArr")!=std::string::npos,"An interior address replaced a sized symbol");
    const std::array selected{row};need(!d::apply_names(*f.editor,f.image,plan,selected),"A refused interior name was applied");
}
TEST_CASE(apply_names_keeps_the_existing_convert_relocations_refusal) {
    Fixture f;f.write();f.open();const auto plan=f.compare().name_proposals;auto legacy=f.editor->draft();
    legacy.references.push_back({"legacy",{},Rva{0x3020},RelocationKind::Dir32,"g",0,Rva{0x1010},diffzilla::ReferenceState::Unresolved});
    std::string expected;try{require_converted_relocations(legacy);}catch(const ValidationError& error){expected=error.what();}
    need(!expected.empty(),"The legacy fixture does not need conversion");
    const std::array selected{index(plan,"_new_g")};Observe observe;
    try{d::selected_names(legacy,f.image,plan,selected);need(false,"Apply names accepted undecided relocations");}
    catch(const ValidationError& error){need(error.what()==expected && reads==0,"Apply names changed the conversion refusal or read an object");}
}
TEST_CASE(section_targets_are_not_proposed_as_linkage_names) {
    Fixture f;
    const auto code=body({0x55,0x8b,0xec,0xe8,0,0,0,0,0xa1,8,0,0,0,0x5d,0xc3,0xcc,0x33,0xc0,0xc3});
    const Section text{"code",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{code}};
    const Section data{"data",".data",Rva{0x3000},4,SectionKind::Data,InitializedData{std::vector<std::byte>(16)}};
    const auto object=emit_coff(ExportPlan({text,data},{{"f","_f",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},15},
        {"g","_new_g",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",16},3}},
        {{"call","code",4,RelocationKind::Rel32,"g",0},{"load","code",9,RelocationKind::Dir32,{},8,"data"}}));
    testing::PdbDiffFixture::write(f.objects/"yours.obj",object.bytes);f.open();const auto plan=f.compare().name_proposals;
    need(std::ranges::none_of(plan.rows,[](const auto& row){return row.proposed==".data";}),"A section name became a linkage name");
    need(index(plan,"_new_g")<plan.rows.size(),"A section operand hid an unrelated proved callee");
}
TEST_CASE(an_addend_must_not_move_an_established_target_outside_its_symbol) {
    Fixture f;f.original.symbol("gArr").rva=Rva{0x3010};f.original.put_word(0x1009,f.original.base()+0x3018);
    const auto code=body({0x55,0x8b,0xec,0xe8,0,0,0,0,0xa1,12,0,0,0,0x5d,0xc3,0xcc,0x33,0xc0,0xc3});
    const auto object=coff({{".text",code,text_flags,{{4,1,rel32},{9,2,dir32}}},{".data",body({0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}),data_flags,{}}},
        {{"_f",0,1,external,function_type},{"_new_g",16,1,external,function_type},{"_new_arr",0,2,external}});
    testing::PdbDiffFixture::write(f.objects/"yours.obj",object);f.open();const auto plan=f.compare().name_proposals;
    const auto a=index(plan,"_new_arr");need(!plan.rows[a].selectable && plan.rows[a].conflict.find("outside _gArr")!=std::string::npos,"A layout change was treated as a rename");
}
// Create module stores the address right behind an allocation as its symbol and a distance. No name is there yet.
TEST_CASE(a_stored_target_that_ends_in_front_of_an_address_does_not_stop_a_name) {
    const auto proposed = [](std::optional<std::uint64_t> size, const std::string& yours, std::uint32_t front = 0x3000) {
        Fixture f; f.write("yours.obj", "_g", yours, false, true);
        auto& p = f.original.project;
        p.toolchain = "watcom10.6"; p.schema_version = 3; p.required_features["toolchain"] = 2;
        // The symbol in front is in another module, and your object has a static behind it.
        p.modules = {{"m", "Module", "yours.obj", "modules/m.toml"}, {"other", "Other", "other.obj", "modules/other.toml"}};
        p.contributions = {{"code", "m", p.sections.front().id, Rva{0x1000}, 0x20, SectionKind::Code, 1}};
        f.original.symbol("f").contribution_id = "code";
        f.original.symbol("g").contribution_id = "code";
        auto& symbol = f.original.symbol("gArr");
        const auto section = std::ranges::find_if(p.sections, [](const auto& s) { return s.start.value == 0x3000; });
        p.contributions.push_back({"data", "other", section->id, Rva{front}, 0x20, SectionKind::Data, 1});
        symbol.name = "_front"; symbol.rva = Rva{front}; symbol.size = size; symbol.contribution_id = "data";
        f.original.put_word(0x1009, f.original.base() + 0x3010);
        p.references = {{"call", "code", Rva{0x1004}, RelocationKind::Rel32, "g", 0, Rva{0x1010}},
            {"load", "code", Rva{0x1009}, RelocationKind::Dir32, "gArr", 0x3010 - front, Rva{0x3010}}};
        f.open();
        const auto plan = f.compare().name_proposals;
        return std::ranges::any_of(plan.rows, [&](const auto& row) { return row.proposed == yours && row.rva == 0x3008; });
    };
    need(proposed(8, "_new_arr"), "A stored target that ends in front of the address stops the name");
    need(proposed(16, "_new_arr"), "A stored target that ends at the address stops the name");
    need(!proposed(20, "_new_arr"), "The address is in the symbol of another module");
    need(!proposed({}, "_new_arr"), "Nothing says where the symbol of another module ends");
}
TEST_CASE(replicated_home_and_copy_names_are_refused) {
    test::TempDir temp{"names-replicated"};testing::DiffReplicaFixture f(temp.path(),true);
    for(const auto& symbol:f.project.symbols)if(symbol.id=="copy-a" || symbol.id=="copy-b") {
        const auto file=parse_names_list("address,name,current,ticked\n"+std::to_string(f.image.image_base()+symbol.rva->value)+",_Changed,"+symbol.name+",1\n");
        auto fixed=file;fixed.rows[0].address=f.image.image_base()+symbol.rva->value;fixed.rows[0].decimal.reset();
        const auto plan=plan_names_list(f.project,f.image,fixed,{},nullptr,true);
        need(plan.empty() && plan.entries[0].reason.find("replicated group")!=std::string::npos,"A replicated symbol rename left its group name behind");
    }
}
TEST_CASE(proposal_planning_at_two_sizes_has_linear_work) {
    Fixture f;f.write();auto& p=f.original.project;
    p.modules={{"m","Module","yours.obj","modules/m.toml"}};
    p.contributions={{"code","m",p.sections.front().id,Rva{0x1000},0x20,SectionKind::Code,1}};
    f.original.symbol("f").contribution_id="code";f.original.symbol("f").size=15;
    f.original.symbol("g").contribution_id="code";f.original.symbol("g").size=3;
    p.references={{"call","code",Rva{0x1004},RelocationKind::Rel32,"g",0,Rva{0x1010}},
        {"load","code",Rva{0x1009},RelocationKind::Dir32,"gArr",8,Rva{0x3008}}};
    f.open();const auto object=d::load_coff(f.objects/"yours.obj");
    auto original=d::project_symbol_input(f.view(),f.image,Listing(f.view(),&f.image),"f",{},nullptr,true);
    auto rebuilt=d::read_rebuilt_symbol(object,0);d::resolve_reference_addresses(rebuilt,f.view());d::trim_fill(original,rebuilt,true);
    const auto comparison=d::compare(original,rebuilt);
    const auto run=[&](std::size_t count){std::vector<std::vector<d::NameProposal>> groups;groups.reserve(count);std::size_t work=0;
        for(std::size_t n=0;n<count;++n) {
            auto rows=d::name_proposals(original,rebuilt,comparison,f.image,{},nullptr,&work);
            need(rows.size()==2,"The scaling fixture did not build proposals: original="+std::to_string(original.size)+", rebuilt="+std::to_string(rebuilt.size)+", strict="+std::to_string(comparison.strict_percent));
            for(auto& row:rows)row.objects.push_back({"object"+std::to_string(n)+".obj","1","1"});
            groups.push_back(std::move(rows));
        }
        auto rows=d::merge_name_proposals(groups,&work);
        need(rows.size()==2 && rows[0].objects.size()==count,"Building dropped a large project's evidence");
        return work+d::plan_name_proposals(f.view(),f.image,std::move(rows)).work;};
    const auto a=run(15000),b=run(30000);std::cout<<"proposal planning 15000="<<a<<"; 30000="<<b<<" visits\n";
    need(a>15000*10 && b<=2*a && b>=2*a-128,"Proposal building and planning work was not linear");
}
TEST_CASE(merging_thirty_thousand_objects_is_linear) {
    const auto run=[](std::size_t count){
        std::vector<std::vector<d::NameProposal>> groups(count);
        for(std::size_t i=0;i<count;++i){d::NameProposal row;row.rva=static_cast<std::uint32_t>(i);row.proposed="_n"+std::to_string(i);groups[i].push_back(row);}
        std::size_t work=0;const auto merged=d::merge_name_proposals(groups,&work);need(merged.size()==count,"A cap dropped names");return work;
    };
    const auto a=run(15000),b=run(30000);
    std::cout<<"proposal merge 15000="<<a<<"; 30000="<<b<<" visits\n";
    need(a==30000 && b==60000,"Proposal work must be linear");
}
}
int main(int argc,char** argv){
    if (argc == 3 && std::string_view(argv[1]) == "--unnamed-fixture") {
        LocateFixture f;
        f.is_static = true;
        f.prepare();
        f.write_object();
        f.open();
        const fs::path root(argv[2]);
        fs::create_directories(root);
        fs::copy(f.root, root / "project", fs::copy_options::recursive);
        fs::copy(f.objects, root / "objects", fs::copy_options::recursive);
        testing::PdbDiffFixture::write(root / "original.exe", f.original.bytes);
        return 0;
    }
    if(argc==3 && (std::string_view(argv[1])=="--fixture" || std::string_view(argv[1])=="--withheld-fixture")) {
        Fixture f;f.write();
        if(std::string_view(argv[1])=="--withheld-fixture") {
            const auto object=coff({{".text",body({0x55,0x8b,0xec,0xe8,0,0,0,0,0xa1,8,0,0,0,0x5d,0xc3,0xcc,0x33,0xc0,0xc3}),text_flags,{{4,1,rel32},{9,2,dir32}}},
                {".data",std::vector<std::byte>(20),data_flags,{}}},
                {{"_f",0,1,external,function_type},{"_new_g",16,2,external},{"_gArr",0,2,external},{"_tail",16,1,external,function_type}});
            testing::PdbDiffFixture::write(f.objects/"yours.obj",object);
        }
        f.open();const fs::path root(argv[2]);fs::create_directories(root);
        fs::copy(f.root,root/"project",fs::copy_options::recursive);
        fs::copy(f.objects,root/"objects",fs::copy_options::recursive);
        testing::PdbDiffFixture::write(root/"original.exe",f.original.bytes);return 0;
    }
    return test::run(argc,argv);
}
