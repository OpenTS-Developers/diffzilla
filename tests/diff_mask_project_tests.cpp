#include "../src/diff_project.hpp"
#include "../src/diff_image_masks.hpp"
#include "../src/revision_editor.hpp"
#include "diff_archive_fixture.hpp"
#include "diff_fixture.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/edit.hpp"
#include <chrono>
#include <iostream>
#include "test_case.hpp"

namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
using ::diffzilla::test::need;
void write(const std::filesystem::path& path, const std::vector<std::byte>& bytes)
{
    std::ofstream out(path, std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
DiffMask decision(const PeImage& image)
{
    DiffMask m;
    m.id = "review";
    m.image_sha256 = image.sha256();
    m.unit = "unit";
    m.symbol = "entry";
    m.offset = 1;
    m.size = 1;
    m.note = "Reviewed synthetic mismatch";
    return m;
}
std::vector<std::byte> changed_object(const testing::DiffFixture& fixture)
{
    auto raw = read_binary(fixture.object_path);
    const auto parsed = d::parse_coff(raw);
    const auto index = *d::find_definition(parsed, "Entry");
    raw[parsed.sections()[*parsed.symbols()[index].section].raw_offset + parsed.symbols()[index].value + 1] =
        std::byte{2};
    return raw;
}
d::Object alias_object(bool other_section = false, bool ambiguous = false)
{
    const std::vector<std::byte> body{std::byte{0xb8}, std::byte{2}, std::byte{0},
                                      std::byte{0},    std::byte{0}, std::byte{0xc3}};
    std::vector<Section> sections{{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}}};
    if (other_section)
        sections.push_back({"data", ".data", Rva{0x2000}, 1, SectionKind::Data, InitializedData{{std::byte{0}}}});
    std::vector<Symbol> symbols{
        {"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6},
        {"alias",
         "Alias",
         SymbolBinding::External,
         SymbolKind::Data,
         DefinedSymbol{other_section ? "data" : "text", other_section ? 0u : 3u},
         {}}};
    if (ambiguous)
        symbols.push_back({"other", "Other", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"text", 4}, {}});
    auto raw = emit_coff(ExportPlan(std::move(sections), std::move(symbols), {})).bytes;
    if (ambiguous) {
        const auto parsed = d::parse_coff(raw);
        const auto index = *d::find_definition(parsed, "Other");
        std::uint32_t table = 0;
        for (unsigned i = 0; i < 4; ++i)
            table |= std::to_integer<std::uint32_t>(raw[8 + i]) << (8 * i);
        const auto at = table + parsed.symbols()[index].raw_index * 18;
        const std::string name = "Alias";
        for (unsigned i = 0; i < 8; ++i)
            raw[at + i] = i < name.size() ? std::byte(name[i]) : std::byte{0};
    }
    return d::parse_coff(raw);
}
void archive_bindings(const testing::DiffFixture& fixture, const PeImage& image)
{
    const auto changed = changed_object(fixture);
    auto bytes = std::vector<std::byte>{std::byte{'!'}, std::byte{'<'}, std::byte{'a'}, std::byte{'r'},
                                        std::byte{'c'}, std::byte{'h'}, std::byte{'>'}, std::byte{'\n'}};
    testing::archive_append(bytes, "chosen.obj/", changed);
    testing::archive_append(bytes, "different.obj/", read_binary(fixture.object_path));
    const auto archive = d::parse_archive(bytes);
    auto object = archive.object(0);
    const auto index = *d::find_definition(object, "Entry");
    const auto base = d::read_rebuilt_symbol(object, index);
    const auto relative = object.sections()[*object.symbols()[index].section].raw_offset + base.address;
    const auto origin = archive.members()[0].data_offset + relative;
    detail::RevisionEditor editor(load_project_snapshot(fixture.root));
    auto mask = decision(image);
    mask.location = DiffMaskLocation::File;
    mask.symbol.clear();
    mask.side = DiffMaskSide::Base;
    mask.offset = origin + 1;
    editor.update_diff_configuration("Archive file mask", with_diff_mask({}, mask));
    const auto model = editor.draft();
    Listing listing(model, &image);
    const auto target = d::project_symbol_input(model, image, listing, "entry");
    auto options = d::configured_options(model.diff_configuration());
    const auto bound =
        d::bind_project_masks(options, model, &image, object, index, target, base, {}, nullptr, &archive, 0);
    const auto result = d::compare(target, base, options);
    need(bound.base_file_offset == origin && bound.base_member_identity == archive.members()[0].identity &&
             bound.base_input_sha256 == archive.sha256() && bound.base.applied.size() == 1 &&
             options.base_masks[0] == d::MaskSpan{1, 1} && result.complete && result.strict_percent < 100 &&
             result.masked->strict_percent == 100,
         "Archive mask used a member-relative offset or lost captured identity");
    mask.offset = relative + 1;
    editor.update_diff_configuration("Wrong coordinate control", with_diff_mask({}, mask));
    const auto wrong_model = editor.draft();
    auto wrong_options = d::configured_options(wrong_model.diff_configuration());
    const auto wrong = d::bind_project_masks(wrong_options, wrong_model, &image, object, index, target, base, {},
                                             nullptr, &archive, 0);
    need(wrong.base.applied.empty(), "COFF payload offset was mistaken for a container file offset");
    auto untouched = d::CompareOptions{};
    untouched.target_masks = {{99, 1}};
    for (const auto member : {std::size_t{1}, archive.members().size()}) {
        bool refused = false;
        try {
            (void)d::bind_project_masks(untouched, model, &image, object, index, target, base, {}, nullptr, &archive,
                                        member);
        } catch (const ValidationError&) {
            refused = true;
        }
        need(refused && untouched.target_masks == std::vector<d::MaskSpan>{{99, 1}} &&
                 !untouched.mask_settings_resolved,
             "Invalid archive provenance adopted partial mask options");
    }
    std::optional<d::Archive> replaceable = archive;
    NativeTaskControl progress;
    progress.progress = [&](const NativeTaskProgress&) {
        replaceable.reset();
        object = archive.object(1);
    };
    auto callback_options = d::configured_options(model.diff_configuration());
    const auto captured = d::bind_project_masks(callback_options, model, &image, object, index, target, base, {},
                                                &progress, &*replaceable, 0);
    need(!replaceable && captured.base_file_offset == origin && captured.base.applied.size() == 1,
         "Archive/object replacement during callback invalidated binding provenance");
    const auto bss =
        emit_coff(ExportPlan(
                      {{"bss", ".bss", Rva{0x3000}, 1, SectionKind::Bss, UninitializedData{6}}},
                      {{"entry", "Entry", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"bss", 0}, {}}}, {}))
            .bytes;
    auto bss_bytes = std::vector<std::byte>(bytes.begin(), bytes.begin() + 8);
    testing::archive_append(bss_bytes, "bss.obj/", bss);
    const auto bss_archive = d::parse_archive(bss_bytes);
    const auto bss_object = bss_archive.object(0);
    const auto bss_index = *d::find_definition(bss_object, "Entry");
    const auto bss_base = d::read_rebuilt_symbol(bss_object, bss_index);
    auto bss_options = d::configured_options(model.diff_configuration());
    const auto bss_bound = d::bind_project_masks(bss_options, model, &image, bss_object, bss_index, target, bss_base,
                                                 {}, nullptr, &bss_archive, 0);
    need(!bss_bound.base_file_offset && !bss_bound.base_file_offsets && bss_bound.base.applied.empty(),
         "Archive provenance fabricated initialized BSS file bytes");
}
void image_bindings(const testing::DiffFixture& fixture, const PeImage& image)
{
    auto project = fixture.project;
    project.modules.push_back({"foreign", "Foreign", "foreign.obj", "modules/foreign.toml"});
    auto mask = decision(image);
    mask.unit = "foreign";
    mask.side = DiffMaskSide::Both;
    project.diff_configuration = with_diff_mask({}, mask);
    project.symbols.push_back({"alias", "Alias", {}, {}, Rva{0x1001}, SymbolBinding::External, SymbolKind::Data});
    const auto root = fixture.root.parent_path() / "image-binding";
    save_project_new(project, root);
    detail::RevisionEditor editor(load_project_snapshot(root));
    auto model = editor.draft();
    Listing listing(model, &image);
    const auto target = d::project_symbol_input(model, image, listing, "entry");
    const auto object = alias_object();
    const auto index = *d::find_definition(object, "Entry");
    const auto alias = *d::find_definition(object, "Alias");
    const auto base = d::read_rebuilt_symbol(object, index);
    auto origin = d::MaskInputOrigin::capture(object);
    d::ImageMaskContext context{"foreign", {{"entry", index}, {"alias", alias}}};
    auto options = d::configured_options(model.diff_configuration());
    auto bound = d::bind_image_masks(options, model, image, object, index, target, base, origin, context);
    auto result = d::compare(target, base, options);
    need(bound.target.applied.size() == 1 && bound.base.applied.size() == 1 && result.complete &&
             d::strict_score(result, false).value_or(100) < 100 && d::strict_score(result, true) == 100,
         "Image mask borrowed target ownership instead of the actual input unit");
    context.unit.clear();
    bound = d::bind_image_masks(options, model, image, object, index, target, base, origin, context);
    need(bound.target.findings.empty() && bound.base.applied.empty() && bound.warnings.empty(),
         "Unbound image input borrowed a candidate unit's masks");
    mask.unit = "misspelled";
    editor.update_diff_configuration("Unknown mask unit", with_diff_mask({}, mask));
    model = editor.draft();
    bound = d::bind_image_masks(options, model, image, object, index, target, base, origin, context);
    need(bound.target.findings.empty() && bound.warnings == std::vector<std::string>{
             "Mask \"review\" refers to unknown object \"misspelled\". Correct the mask's object in settings."},
         "A standalone image comparison must show the project warning for an unknown unit");
    mask.unit.clear();
    mask.symbol = "alias";
    mask.offset = 0;
    mask.size = 1;
    editor.update_diff_configuration("Global alias mask", with_diff_mask({}, mask));
    model = editor.draft();
    bound = d::bind_image_masks(options, model, image, object, index, target, base, origin, context);
    need(bound.target.applied.front().span == d::MaskSpan{1, 1} && bound.base.applied.front().span == d::MaskSpan{3, 1},
         "Image alias mask did not retain independent original and rebuilt placement");
    context.pairs.pop_back();
    bound = d::bind_image_masks(options, model, image, object, index, target, base, origin, context);
    need(bound.base.applied.empty() && bound.base.findings.front().state == d::MaskResolutionState::MissingAnchor,
         "Image binding invented a secondary exact-name pairing");
    context.pairs.push_back({"alias", index});
    context.pairs.push_back({"alias", alias});
    bound = d::bind_image_masks(options, model, image, object, index, target, base, origin, context);
    need(bound.base.applied.empty() && bound.base.findings.front().state == d::MaskResolutionState::AmbiguousAnchor,
         "Two physical anchors for an image ID did not remain ambiguous");
    context.pairs = {{"entry", index}, {"alias", alias}};
    const auto other = alias_object(true);
    const auto other_index = *d::find_definition(other, "Entry");
    const auto other_base = d::read_rebuilt_symbol(other, other_index);
    const auto other_origin = d::MaskInputOrigin::capture(other);
    d::ImageMaskContext other_context{"foreign",
                                      {{"entry", other_index}, {"alias", *d::find_definition(other, "Alias")}}};
    bound =
        d::bind_image_masks(options, model, image, other, other_index, target, other_base, other_origin, other_context);
    need(bound.base.findings.front().state == d::MaskResolutionState::OtherStorage,
         "Image mask treated another COFF section as the selected storage domain");
    options.target_masks = {{99, 1}};
    const auto unchanged = options.target_masks;
    bool refused = false;
    try {
        (void)d::bind_image_masks(options, model, image, other, other_index, target, other_base, origin, other_context);
    } catch (const ValidationError&) {
        refused = true;
    }
    need(refused && options.target_masks == unchanged, "Mismatched sealed origin partially adopted image masks");
    // A progress callback can replace caller-owned context and origin after all
    // geometry is consumed, without changing the captured resolution.
    auto mutable_origin = origin;
    NativeTaskControl callback;
    callback.progress = [&](const auto&) {
        context = {};
        mutable_origin = other_origin;
    };
    bound =
        d::bind_image_masks(options, model, image, object, index, target, base, mutable_origin, context, {}, &callback);
    need(context.pairs.empty() && bound.base.applied.size() == 1 && bound.base.applied.front().span == d::MaskSpan{3, 1},
         "Image binding retained mutable context through progress callbacks");
    need(model.work_stats().legacy_materializations == 0, "Image masks flattened the mapping");
}
void local_mask_settings_change_binding_provenance(const std::filesystem::path& root)
{
    testing::DiffFixture fixture(root); const auto image=load_pe(fixture.image_path);
    const auto object=d::parse_coff(read_binary(fixture.object_path));
    detail::RevisionEditor editor(load_project_snapshot(fixture.root));
    const auto config=with_local_text(with_diff_mask({},decision(image)),"schema_version=1\n[masks]\nenabled=false\n");
    editor.update_diff_configuration("Local mask setting",config);
    const auto model=editor.draft(); Listing listing(model,&image);
    const auto target=d::project_symbol_input(model,image,listing,"entry");
    const auto n=*d::find_definition(object,"Entry"); const auto base=d::read_rebuilt_symbol(object,n);
    auto options=d::configured_options(config);
    const auto binding=d::bind_project_masks(options,model,&image,object,n,target,base);
    need(binding.configuration_digest==config.digest(),"Mask binding provenance ignored This machine settings");
}

void tests(const std::filesystem::path& root)
{
    testing::DiffFixture fixture(root);
    const auto image = load_pe(fixture.image_path);
    archive_bindings(fixture, image);
    image_bindings(fixture, image);
    const auto object = d::parse_coff(changed_object(fixture));
    auto project = fixture.project;
    project.symbols.push_back({"alias", "Alias", {}, {}, Rva{0x1001}, SymbolBinding::External, SymbolKind::Data});
    project.symbols.push_back({"unplaced", "Unplaced", {}, {}, {}, SymbolBinding::External, SymbolKind::Data});
    const auto alias_root = root / "with-alias";
    save_project_new(project, alias_root);
    detail::RevisionEditor editor(load_project_snapshot(alias_root));
    struct Case {
        ProjectReadView model;
        d::SymbolInput target, base;
        d::CompareOptions options;
        d::ProjectMaskBinding binding;
    };
    const auto run = [&](DiffMask mask, std::optional<bool> enabled = {}, bool attach_image = true,
                         const d::Object* selected = nullptr) {
        auto config = with_diff_mask({}, std::move(mask));
        if (config.masks()[0].symbol == "unplaced")
            config = with_diff_pair(config, "unit", "unplaced", "Alias");
        editor.update_diff_configuration("Mask fixture", config);
        Case c;
        c.model = editor.draft();
        Listing listing(c.model, &image);
        c.target = d::project_symbol_input(c.model, image, listing, "entry");
        const auto& coff = selected ? *selected : object;
        const auto index = *d::find_definition(coff, "Entry");
        c.base = d::read_rebuilt_symbol(coff, index);
        c.options = d::configured_options(config);
        need(c.target.pending_masks && !d::compare(c.target, c.base, c.options).complete,
             "Unaware consumer silently ignored saved masks");
        c.binding = d::bind_project_masks(c.options, c.model, attach_image ? &image : nullptr, coff, index, c.target,
                                          c.base, enabled);
        return c;
    };
    auto mask = decision(image);
    auto c = run(mask);
    auto compared = d::compare(c.target, c.base, c.options);
    need(compared.complete && compared.strict_percent < 100 && compared.masked &&
             compared.masked->strict_percent == 100,
         "Saved symbol mask was not applied independently of raw measures");
    need(c.binding.target.masked_bytes == 1 && c.binding.base.masked_bytes == 0 && c.options.mask_settings_resolved,
         "Binding did not retain policy/counts");
    need(c.binding.configuration_digest.size() == 64 && c.binding.target_file_offsets && c.binding.base_file_offsets,
         "Binding lost provenance/capabilities");
    need(d::assess_project_masks(c.binding, compared).at("review").state == d::MaskDecisionState::CoversDifference,
         "Mask over a strict difference was classified unnecessary");
    auto matching = decision(image);
    matching.offset = 2;
    auto matched = run(matching);
    auto result = d::compare(matched.target, matched.base, matched.options);
    need(d::assess_project_masks(matched.binding, result).at("review").state == d::MaskDecisionState::NoLongerNeeded,
         "Fully assessed matching decision was not reported");
    auto bad = result;
    bad.masked->target_assessments[0].span.offset++;
    bool wrong_evidence = false;
    try {
        (void)d::assess_project_masks(matched.binding, bad);
    } catch (const ValidationError&) {
        wrong_evidence = true;
    }
    need(wrong_evidence, "Evidence from another range was accepted");
    result.complete = false;
    need(d::assess_project_masks(matched.binding, result).at("review").state == d::MaskDecisionState::Unknown,
         "Incomplete comparison claimed an unnecessary mask");
    matching.side = DiffMaskSide::Both;
    matched = run(matching);
    result = d::compare(matched.target, matched.base, matched.options);
    need(d::assess_project_masks(matched.binding, result).at("review").state == d::MaskDecisionState::NoLongerNeeded,
         "Both matching sides did not complete the decision");
    matching.location = DiffMaskLocation::Rva;
    matching.symbol.clear();
    matching.offset = 0x1002;
    matched = run(matching);
    result = d::compare(matched.target, matched.base, matched.options);
    need(d::assess_project_masks(matched.binding, result).at("review").state == d::MaskDecisionState::MatchesHere,
         "Absent rebuilt RVA evidence claimed the whole mask unnecessary");
    matching.location = DiffMaskLocation::File;
    matching.offset = 0x202;
    matching.size = 16;
    matching.side = DiffMaskSide::Target;
    matched = run(matching);
    result = d::compare(matched.target, matched.base, matched.options);
    need(d::assess_project_masks(matched.binding, result).at("review").state == d::MaskDecisionState::MatchesHere,
         "Clipped decision claimed its unexamined suffix matched");
    matched = run(decision(image), false);
    result = d::compare(matched.target, matched.base, matched.options);
    need(d::assess_project_masks(matched.binding, result).at("review").state == d::MaskDecisionState::NotApplied,
         "Disabled decision was assessed as applied");
    {
        auto opts = c.options;
        auto missing = d::bind_project_mask_scopes(opts, c.model, &image, &c.target, nullptr, {}, nullptr, "unit");
        need(missing.target.applied.size() == 1 && missing.base.applied.empty(),
             "Missing object discarded known target masks");
        auto both_mask = decision(image);
        both_mask.side = DiffMaskSide::Both;
        auto both_case = run(both_mask);
        missing =
            d::bind_project_mask_scopes(opts, both_case.model, &image, &both_case.target, nullptr, {}, nullptr, "unit");
        need(missing.base.findings[0].state == d::MaskResolutionState::MissingInput && missing.base.applied.empty(),
             "Missing object invented rebuilt coordinates");
        auto base_only = decision(image);
        base_only.side = DiffMaskSide::Base;
        auto only = run(base_only);
        auto unmatched = d::bind_project_mask_scopes(opts, only.model, &image, nullptr, &object,
                                                     *d::find_definition(object, "Entry"), &only.base, "unit");
        need(unmatched.target.applied.empty() && unmatched.base.applied.size() == 1,
             "Real rebuilt side did not resolve independently of absent target");
        bool refused_model = false;
        try {
            (void)d::bind_project_mask_scopes(opts, {}, &image, &c.target, nullptr, {}, nullptr, "unit");
        } catch (const ValidationError&) {
            refused_model = true;
        }
        need(refused_model, "Invalid retained model was accepted");
    }
    {
        auto foreign = fixture.project;
        foreign.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
        foreign.contributions.push_back(
            {"other-code", "other", foreign.contributions.front().section_id, Rva{0x1100}, 6, SectionKind::Code, 1});
        foreign.symbols.push_back(
            {"foreign", "Entry", {}, "other-code", Rva{0x1100}, SymbolBinding::External, SymbolKind::Function, 6});
        auto foreign_mask = decision(image);
        foreign_mask.symbol = "foreign";
        foreign_mask.side = DiffMaskSide::Base;
        foreign_mask.unit.clear();
        foreign.diff_configuration = with_diff_mask({}, foreign_mask);
        const auto path = root / "foreign-project";
        save_project_new(foreign, path);
        detail::RevisionEditor state(load_project_snapshot(path));
        const auto view = state.draft();
        Listing selected(view, &image);
        const auto target = d::project_symbol_input(view, image, selected, "entry", {}, nullptr, true);
        auto opts = d::configured_options(view.diff_configuration());
        const auto bound =
            d::bind_project_masks(opts, view, &image, object, *d::find_definition(object, "Entry"), target, c.base);
        need(bound.base.applied.empty() && bound.base.findings[0].state == d::MaskResolutionState::OutsideScope,
             "Secondary mask borrowed a same-named definition from another module");
    }
    const auto first_digest = c.binding.configuration_digest;
    mask.note = "Updated review note";
    c = run(mask);
    need(c.binding.configuration_digest != first_digest, "Unsaved decision change reused configuration identity");
    mask = decision(image);
    c = run(mask, false);
    compared = d::compare(c.target, c.base, c.options);
    need(compared.complete && !compared.masked && compared.strict_percent < 100 && !c.binding.enabled,
         "Explicit off did not restore unmasked comparison");
    mask.side = DiffMaskSide::Both;
    c = run(mask);
    need(c.binding.base.applied[0].span == d::MaskSpan{1, 1}, "Symbol mask borrowed original VA as COFF offset");
    mask = decision(image);
    mask.location = DiffMaskLocation::Rva;
    mask.symbol.clear();
    mask.offset = 0x1001;
    mask.side = DiffMaskSide::Both;
    c = run(mask);
    need(c.binding.target.masked_bytes == 1 &&
             c.binding.base.findings[0].state == d::MaskResolutionState::CoordinateUnavailable,
         "COFF section offset was interpreted as RVA");
    mask.location = DiffMaskLocation::File;
    mask.offset = 0x201;
    mask.side = DiffMaskSide::Target;
    c = run(mask);
    need(c.binding.target.applied[0].span == d::MaskSpan{1, 1}, "Original file offset was not resolved");
    c = run(mask, {}, false);
    need(c.binding.target.findings[0].state == d::MaskResolutionState::CoordinateUnavailable,
         "Missing image invented file coordinates");
    mask.side = DiffMaskSide::Base;
    mask.offset = object.sections()[*object.symbols()[*d::find_definition(object, "Entry")].section].raw_offset + 1;
    c = run(mask);
    need(c.binding.base.masked_bytes == 1 && d::compare(c.target, c.base, c.options).masked->strict_percent == 100,
         "COFF file location was not independent");
    mask = decision(image);
    mask.image_sha256 = std::string(64, 'a');
    c = run(mask);
    need(c.binding.target.findings[0].state == d::MaskResolutionState::OtherImage && c.options.target_masks.empty(),
         "Wrong-image mask applied");
    mask = decision(image);
    mask.unit = "other";
    c = run(mask);
    need(c.binding.target.findings.empty() && c.binding.warnings == std::vector<std::string>{
             "Mask \"review\" refers to unknown object \"other\". Correct the mask's object in settings."},
         "An unknown-unit mask must produce one project warning without per-row resolution");
    mask = decision(image);
    mask.symbol = "missing";
    c = run(mask);
    need(c.binding.target.findings[0].state == d::MaskResolutionState::MissingAnchor, "Dangling symbol was guessed");
    mask = decision(image);
    mask.kind = DiffMaskKind::PostLinkPatch;
    mask.patch = "unavailable";
    c = run(mask);
    need(c.binding.target.findings[0].state == d::MaskResolutionState::MissingPatch &&
             c.binding.target.masked_bytes == 0 && c.options.target_masks.empty(),
         "Unsupported patch reference exempted bytes");
    auto alias = alias_object();
    mask = decision(image);
    mask.symbol = "alias";
    mask.offset = 0;
    mask.side = DiffMaskSide::Both;
    c = run(mask, {}, true, &alias);
    need(c.binding.target.applied[0].span == d::MaskSpan{1, 1} && c.binding.base.applied[0].span == d::MaskSpan{3, 1},
         "Secondary base anchor borrowed target-relative layout");
    mask.symbol = "unplaced";
    c = run(mask, {}, true, &alias);
    need(c.binding.target.findings[0].state == d::MaskResolutionState::CoordinateUnavailable &&
             c.binding.base.applied[0].span == d::MaskSpan{3, 1},
         "Known base coordinates depended on an unavailable original RVA");
    mask.symbol = "alias";
    auto separated = alias_object(true);
    c = run(mask, {}, true, &separated);
    need(c.binding.base.findings[0].state == d::MaskResolutionState::OtherStorage && c.binding.base.masked_bytes == 0,
         "Mask crossed COFF section domains");
    auto ambiguous = alias_object(false, true);
    c = run(mask, {}, true, &ambiguous);
    need(c.binding.base.findings[0].state == d::MaskResolutionState::AmbiguousAnchor &&
             c.binding.base.masked_bytes == 0,
         "Ambiguous name was selected by nearby section/address");
    c = run(decision(image));
    auto public_model = c.model;
    auto public_target = c.target;
    auto public_base = c.base;
    auto public_object = object;
    auto options = c.options;
    NativeTaskControl mutation;
    mutation.progress = [&](const NativeTaskProgress&) {
        public_model = {};
        public_target = {};
        public_base = {};
        public_object = alias;
        options.criteria.name = false;
    };
    const auto sealed =
        d::bind_project_masks(options, public_model, &image, public_object, *d::find_definition(object, "Entry"),
                              public_target, public_base, {}, &mutation);
    need(sealed.target.masked_bytes == 1 && options.criteria.name,
         "Progress callback changed binding request geometry/options");
    options = {};
    options.target_masks = {{99, 1}};
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl control{stop.get_token()};
    bool cancelled = false;
    try {
        d::bind_project_masks(options, c.model, &image, object, *d::find_definition(object, "Entry"), c.target, c.base,
                              {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled && options.target_masks == std::vector<d::MaskSpan>{{99, 1}} && !options.mask_settings_resolved,
         "Cancelled binding partially adopted options");
    std::stop_source midway;
    NativeTaskControl mid{midway.get_token()};
    mid.progress = [&](const NativeTaskProgress&) { midway.request_stop(); };
    cancelled = false;
    try {
        d::bind_project_masks(options, c.model, &image, object, *d::find_definition(object, "Entry"), c.target, c.base,
                              {}, &mid);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled && options.target_masks == std::vector<d::MaskSpan>{{99, 1}},
         "Progress cancellation partially adopted bindings");
    auto wrong_bytes = read_binary(fixture.image_path);
    wrong_bytes[0x201] = std::byte{3};
    const auto wrong_image = parse_pe(std::move(wrong_bytes));
    bool refused = false;
    try {
        d::bind_project_masks(options, c.model, &wrong_image, object, *d::find_definition(object, "Entry"), c.target,
                              c.base);
    } catch (const ValidationError&) {
        refused = true;
    }
    need(refused && options.target_masks == std::vector<d::MaskSpan>{{99, 1}},
         "Wrong original image partially adopted bindings");
    need(editor.work().materializations == 0 && c.model.work_stats().legacy_materializations == 0,
         "Mask binding flattened mapping tables");
}
void emit(const std::filesystem::path& directory)
{
    testing::DiffFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    const auto snapshot = load_project_snapshot(fixture.root);
    ProjectEditor editor(snapshot);
    const auto config = with_diff_mask({}, decision(image));
    editor.apply("Save mask fixture", [&](Project& p) { p.diff_configuration = config; });
    (void)commit_project_changes(snapshot, editor.prepare_save("Save mask fixture"));
    write(fixture.object_path, changed_object(fixture));
}
} // namespace
int main(int argc, char** argv)
{
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--emit-fixture") {
            need(std::filesystem::create_directory(argv[2]), "Fixture directory must be new");
            emit(argv[2]);
            return 0;
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return ::diffzilla::test::run(argc, argv, {
        {"tests", [] { ::diffzilla::test::TempDir root; tests(root.path()); }},
        {"local_mask_settings_change_binding_provenance", [] { ::diffzilla::test::TempDir root; local_mask_settings_change_binding_provenance(root.path()); }},
    });
}
