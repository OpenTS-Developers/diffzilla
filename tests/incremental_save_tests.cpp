#include "diffzilla/edit.hpp"

#include <algorithm>
#include <chrono>
#include <iostream>
#include <map>
#include <random>
#include <set>
#include <tuple>
#include "test_case.hpp"

// Saves write only the partitions holding changed rows and rebuild the saved
// snapshot from the base rows of unchanged files. Random edits across families,
// partitions, moves and partition overflow must commit a snapshot equal to
// loading the written project, holding exactly the draft's records, and leave
// every unchanged file untouched. Debug builds also compare each step with the
// complete writer and loader.
namespace {
using namespace diffzilla;

using ::diffzilla::test::require;

class TemporaryDirectory {
public:
    TemporaryDirectory()
    {
        const auto seed = std::chrono::steady_clock::now().time_since_epoch().count();
        for (unsigned attempt = 0; attempt < 100; ++attempt) {
            auto candidate = std::filesystem::temp_directory_path()
                / ("diffzilla-incremental-save-" + std::to_string(seed) + "-" + std::to_string(attempt));
            if (std::filesystem::create_directory(candidate)) { path = std::move(candidate); return; }
        }
        throw std::runtime_error("Cannot create incremental save test directory");
    }
    ~TemporaryDirectory() { std::error_code ignored; std::filesystem::remove_all(path, ignored); }
    std::filesystem::path path;
};

constexpr std::uint32_t dense_window = 0x40000;

// One window is nearly full of reference rows so additions split it; the
// other contributions spread over several address partitions.
Project fixture()
{
    Project p;
    p.id = "project"; p.name = "Incremental save";
    p.image = {"image", "synthetic.exe", std::string(64, 'a'), 0x400000, 0x300000};
    p.sections = {{"data", ".data", Rva{0x1000}, 0x2ff000}};
    p.modules = {{"module-a", "a", "a.obj", {}}, {"module-b", "b", "b.obj", {}}, {"module-c", "c", "c.obj", {}}};
    std::uint32_t at = 0x1000;
    for (unsigned i = 0; i < 160; ++i) {
        if (i == 70) at = dense_window;
        const auto id = "c" + std::to_string(i);
        p.contributions.push_back({id, p.modules[i % 3].id, "data", Rva{at}, 0x100, SectionKind::Data, 4});
        p.symbols.push_back({"s" + std::to_string(i), "_s" + std::to_string(i), {}, id, Rva{at}});
        at += i < 70 ? 0x100 : 0x6000;
    }
    for (unsigned i = 0; i < 40; ++i) p.symbols.push_back({"x" + std::to_string(i), "_x" + std::to_string(i)});
    unsigned next = 0;
    for (unsigned c = 0; c < 64; ++c) for (unsigned field = 0; field < 64; ++field) {
        const auto& owner = p.contributions[c];
        p.references.push_back({"r" + std::to_string(next++), owner.id, Rva{owner.rva.value + field * 4},
            RelocationKind::Dir32, p.symbols[(c + field) % 160].id, 0, std::nullopt, ReferenceState::Accepted});
    }
    for (unsigned c = 70; c < 160; ++c) for (unsigned field = 0; field < 8; ++field) {
        const auto& owner = p.contributions[c];
        p.references.push_back({"r" + std::to_string(next++), owner.id, Rva{owner.rva.value + field * 4},
            field % 2 ? RelocationKind::Rel32 : RelocationKind::Dir32, p.symbols[(c * 7 + field) % 200].id,
            static_cast<std::int64_t>(field) - 4, std::nullopt, field % 3 ? ReferenceState::Accepted : ReferenceState::Rejected});
    }
    p.diagnostics = {{Severity::Warning, "note", "c1", "module-a", "first"}, {Severity::Error, "check", "s2", "module-b", "second"}};
    return p;
}

bool same_reference(const ProjectReference& a, const ProjectReference& b)
{
    return std::tie(a.id, a.contribution_id, a.source, a.kind, a.target_id, a.addend, a.observed_target, a.state, a.provenance)
        == std::tie(b.id, b.contribution_id, b.source, b.kind, b.target_id, b.addend, b.observed_target, b.state, b.provenance);
}
bool same_symbol(const ProjectSymbol& a, const ProjectSymbol& b)
{
    return std::tie(a.id, a.name, a.display_name, a.contribution_id, a.rva, a.binding, a.kind, a.size, a.type_id, a.catalog_id, a.provenance)
        == std::tie(b.id, b.name, b.display_name, b.contribution_id, b.rva, b.binding, b.kind, b.size, b.type_id, b.catalog_id, b.provenance);
}
bool same_contribution(const Contribution& a, const Contribution& b)
{
    return std::tie(a.id, a.module_id, a.section_id, a.rva, a.size, a.kind, a.alignment, a.comdat, a.provenance)
        == std::tie(b.id, b.module_id, b.section_id, b.rva, b.size, b.kind, b.alignment, b.comdat, b.provenance);
}
bool same_diagnostic(const Diagnostic& a, const Diagnostic& b)
{
    return std::tie(a.severity, a.code, a.entity_id, a.module_id, a.message) == std::tie(b.severity, b.code, b.entity_id, b.module_id, b.message);
}

// Same records in the same order, with the same files and saved locations.
void require_same_snapshot(const Project& a, const Project& b, std::string_view context)
{
    const auto fail = [&](std::string_view what) { require(false, std::string(context) + ": snapshot differs in " + std::string(what)); };
    if (a.digest != b.digest || !(a.files == b.files)) fail("files");
    if (!std::ranges::equal(a.contributions, b.contributions, same_contribution)) fail("contributions");
    if (!std::ranges::equal(a.symbols, b.symbols, same_symbol)) fail("symbols");
    if (!std::ranges::equal(a.references, b.references, [](const auto& x, const auto& y) {
            return same_reference(x, y) && x.file == y.file && x.line == y.line; })) fail("references");
    if (!std::ranges::equal(a.diagnostics, b.diagnostics, same_diagnostic)) fail("diagnostics");
    if (!std::ranges::equal(a.modules, b.modules, [](const auto& x, const auto& y) {
            return std::tie(x.id, x.name, x.object_path, x.file) == std::tie(y.id, y.name, y.object_path, y.file); })) fail("modules");
}

// The saved records equal the draft's, by ID (order follows the file layout).
template<class T, class Same>
void require_same_records(const std::vector<T>& saved, const std::vector<T>& draft, Same same, std::string_view what)
{
    std::map<std::string_view, const T*> expected;
    for (const auto& record : draft) expected.emplace(record.id, &record);
    require(saved.size() == expected.size(), std::string(what) + " count differs from the draft");
    for (const auto& record : saved) {
        const auto found = expected.find(record.id);
        require(found != expected.end() && same(record, *found->second), std::string(what) + " differs from the draft");
    }
}

struct Editor {
    std::mt19937 random;
    Project draft;
    unsigned next = 100000;

    std::size_t pick(std::size_t size) { return std::uniform_int_distribution<std::size_t>(0, size - 1)(random); }
    const Contribution& contribution() { return draft.contributions[pick(draft.contributions.size())]; }
    std::string target() { return draft.symbols[pick(draft.symbols.size())].id; }
    bool targeted(std::string_view id) const
    {
        return std::ranges::any_of(draft.references, [&](const auto& r) { return r.target_id == id; });
    }

    void edit()
    {
        switch (pick(11)) {
        case 0: { auto& s = draft.symbols[pick(draft.symbols.size())]; s.name = "_renamed" + std::to_string(next++); break; }
        case 1: { auto& r = draft.references[pick(draft.references.size())]; r.target_id = target(); r.addend = static_cast<std::int64_t>(pick(9)) - 4; break; }
        case 2: { auto& r = draft.references[pick(draft.references.size())];
                  r.state = r.state == ReferenceState::Accepted ? ReferenceState::Rejected : ReferenceState::Accepted; break; }
        case 3: { // Move a reference into another contribution, usually another partition.
                  auto& r = draft.references[pick(draft.references.size())]; const auto& owner = contribution();
                  r.contribution_id = owner.id; r.source = Rva{owner.rva.value + static_cast<std::uint32_t>(pick(64)) * 4}; break; }
        case 4: { // Additions, mostly into the nearly full window.
                  const auto count = 1 + pick(40);
                  for (std::size_t i = 0; i < count; ++i) {
                      const auto& owner = pick(4) ? draft.contributions[pick(64)] : contribution();
                      draft.references.push_back({"n" + std::to_string(next++), owner.id, Rva{owner.rva.value + static_cast<std::uint32_t>(pick(64)) * 4},
                          RelocationKind::Dir32, target(), 0, std::nullopt, ReferenceState::Accepted});
                  }
                  break; }
        case 5: { const auto count = 1 + pick(20);
                  for (std::size_t i = 0; i < count && draft.references.size() > 1; ++i) draft.references.erase(draft.references.begin() + static_cast<std::ptrdiff_t>(pick(draft.references.size())));
                  break; }
        case 6: { // Symbols without addresses live in hash partitions.
                  if (pick(2)) draft.symbols.push_back({"h" + std::to_string(next++), "_h" + std::to_string(next++)});
                  else {
                      const auto at = pick(draft.symbols.size());
                      if (draft.symbols[at].contribution_id.empty() && !targeted(draft.symbols[at].id)) draft.symbols.erase(draft.symbols.begin() + static_cast<std::ptrdiff_t>(at));
                  }
                  break; }
        case 7: { // Moving a symbol between contributions changes its partition.
                  auto& s = draft.symbols[pick(draft.symbols.size())]; const auto& owner = contribution();
                  s.contribution_id = owner.id; s.rva = Rva{owner.rva.value + static_cast<std::uint32_t>(pick(0x40))}; break; }
        case 8: { auto& m = draft.modules[pick(draft.modules.size())]; m.name = "module" + std::to_string(next++); break; }
        case 9: { if (pick(2) || draft.diagnostics.empty()) draft.diagnostics.push_back({Severity::Warning, "note", "c3", "module-c", "d" + std::to_string(next++)});
                  else draft.diagnostics.erase(draft.diagnostics.begin() + static_cast<std::ptrdiff_t>(pick(draft.diagnostics.size())));
                  break; }
        default: { auto& c = draft.contributions[pick(draft.contributions.size())]; c.alignment = c.alignment == 4u ? 8u : 4u; break; }
        }
    }
};

void run(unsigned seed, unsigned rounds)
{
    TemporaryDirectory directory;
    const auto root = directory.path / "project";
    save_project_new(fixture(), root);
    auto snapshot = load_project_snapshot(root);
    Editor editor{std::mt19937{seed}, snapshot.project()};
    require(prepare_project_changes(snapshot, editor.draft, "No changes").files().empty(), "An unchanged draft changed files");
    bool split = false;
    for (unsigned round = 0; round < rounds; ++round) {
        const auto context = "seed " + std::to_string(seed) + " round " + std::to_string(round);
        editor.draft = snapshot.project();
        const auto edits = 1 + editor.pick(4);
        for (std::size_t i = 0; i < edits; ++i) editor.edit();
        const auto changes = prepare_project_changes(snapshot, editor.draft, "Random edits");
        const auto commit = commit_project_changes(snapshot, changes);
        const auto& saved = commit.snapshot.project();
        const auto loaded = load_project_snapshot(root);
        require_same_snapshot(loaded.project(), saved, context);
        require_same_records(saved.contributions, editor.draft.contributions, same_contribution, context + " contributions");
        require_same_records(saved.symbols, editor.draft.symbols, same_symbol, context + " symbols");
        require_same_records(saved.references, editor.draft.references, same_reference, context + " references");
        require(std::ranges::is_permutation(saved.diagnostics, editor.draft.diagnostics, same_diagnostic), context + " diagnostics differ from the draft");
        std::set<std::string> touched;
        for (const auto& file : changes.files()) touched.insert(file.path);
        for (const auto& [path, bytes] : snapshot.project().files)
            if (!touched.contains(path)) require(saved.files.contains(path) && saved.files.at(path) == bytes, context + ": an unchanged file was rewritten");
        for (const auto& [path, bytes] : saved.files) {
            (void)bytes;
            split |= path.starts_with("relocs/") && path.find("-") != path.npos && !snapshot.project().files.contains(path) && path.starts_with("relocs/0-");
        }
        snapshot = commit.snapshot;
    }
    require(split, "Random additions never split the nearly full reference partition");
}
} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"run", [] { for (unsigned seed = 1; seed <= 2; ++seed) run(seed, 25); }},
    });
}
