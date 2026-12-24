#include "diffzilla/import_names.hpp"
#include "diffzilla/seed.hpp"
#include "diffzilla/coff.hpp"
#include "diff_archive_fixture.hpp"
#include "synthetic_pe.hpp"
#include "import_library_fixture.hpp"
#include "../src/import_library_descriptor.hpp"
#include <algorithm>
#include <iostream>
#include <new>
#include "test_case.hpp"
#ifdef _MSC_VER
#include <crtdbg.h>
#endif
namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
using ::diffzilla::test::need;
std::vector<std::byte> object(std::string symbol, std::string name)
{
    return testing::long_import_fixture(std::move(symbol), std::move(name));
}

d::Archive library(bool matching = true, bool refused_first = false)
{
    std::vector<std::byte> bytes;
    for (auto c : std::string_view("!<arch>\n"))
        bytes.push_back(std::byte(static_cast<unsigned char>(c)));
    if (refused_first) {
        auto broken = object("__imp__Ignored", "Ignored");
        broken.resize(20);
        testing::archive_append(bytes, "refused.obj/", broken);
    }
    testing::archive_append(bytes, "first.obj/",
                            object("__imp__GetStdHandle@4", matching ? "GetStdHandle" : "OtherFirst"));
    testing::archive_append(bytes, "second.obj/",
                            object("__imp__ExitProcess@4", matching ? "ExitProcess" : "OtherSecond"));
    testing::archive_append(bytes, "descriptor.obj/", testing::import_descriptor_fixture());
    return d::parse_archive(bytes);
}
Project mapping(const PeImage& image)
{
    auto out = create_project(image, "Import naming regression", "synthetic.exe");
    seed_imports(out, image);
    return out;
}
std::string fingerprint(const Project& project)
{
    std::string out;
    const auto add = [&](const std::string& s) { out += std::to_string(s.size()) + ":" + s; };
    for (const auto& symbol : project.symbols) {
        add(symbol.id);
        add(symbol.name);
    }
    for (const auto& table : project.extra_tables) {
        add(table.path);
        for (const auto& s : table.header)
            add(s);
        for (const auto& row : table.rows)
            for (const auto& s : row)
                add(s);
    }
    return out;
}
std::uint32_t word(const std::vector<std::byte>& bytes, std::size_t at)
{
    std::uint32_t out = 0;
    for (unsigned n = 0; n < 4; ++n)
        out |= std::to_integer<std::uint32_t>(bytes.at(at + n)) << (8 * n);
    return out;
}
void descriptor_records()
{
    for (bool optional : {false, true}) {
        const auto raw =
            testing::import_descriptor_fixture("KERNEL32.extra.dll", "__IMPORT_DESCRIPTOR_custom", optional);
        const auto record = detail::inspect_import_descriptor(raw);
        need(record && record->library == "KERNEL32.extra.dll" && record->symbol == "__IMPORT_DESCRIPTOR_custom",
             "Descriptor did not retain its full DLL identity");
        bool refused = false;
        try {
            (void)d::parse_coff(raw);
        } catch (const ValidationError&) {
            refused = true;
        }
        need(refused, "Descriptor metadata became an ordinary comparable object");
        for (std::size_t size = 0; size < raw.size(); ++size) {
            bool accepted = false;
            try {
                accepted = detail::inspect_import_descriptor(std::span(raw).first(size)).has_value();
            } catch (const ValidationError&) {
            }
            need(!accepted, "Truncated descriptor produced evidence");
        }
    }
    auto bytes = testing::import_descriptor_fixture();
    const auto record = detail::inspect_import_descriptor(bytes);
    NativeTaskControl control;
    control.progress = [&](const auto& update) {
        if (update.phase == "import-descriptor-owned") {
            bytes.clear();
            bytes.shrink_to_fit();
        }
    };
    bytes = testing::import_descriptor_fixture();
    const auto owned = detail::inspect_import_descriptor(bytes, &control);
    need(bytes.empty() && owned && record && owned->library == record->library,
         "Descriptor retained a caller-owned input span");
    const auto raw = testing::import_descriptor_fixture();
    const auto reloc = word(raw, 20 + 224 + 24), symbols = word(raw, 8), payload = word(raw, 20 + 224 + 20);
    for (unsigned variant = 0; variant != 8; ++variant) {
        auto broken = raw;
        if (variant == 0)
            testing::put16(broken, reloc + 18, 6);
        if (variant == 1)
            testing::put32(broken, reloc + 10 + 4, 7);
        if (variant == 2)
            testing::put32(broken, reloc + 10, 11);
        if (variant == 3)
            broken[symbols + 2 * 18 + 16] = std::byte{104};
        if (variant == 4)
            testing::put32(broken, payload + 12, 0xffffffff);
        if (variant == 5)
            testing::put32(broken, 20 + 224 + 40 + 36, 0xc0200080);
        if (variant == 6)
            testing::put32(broken, 20 + 224 + 40 + 36, 0xc0200240);
        if (variant == 7)
            testing::put32(broken, 20 + 224 + 36, 0xc0300840);
        bool accepted = false;
        try {
            accepted = detail::inspect_import_descriptor(broken).has_value();
        } catch (const ValidationError&) {
        }
        need(!accepted, "Invalid or ambiguous descriptor expression became DLL identity");
    }
    auto discardable = raw;
    testing::put32(discardable, 20 + 224 + 40 + 36, 0xc2200040);
    need(detail::inspect_import_descriptor(discardable).has_value(),
         "Loader-discardable initialized name bytes were treated as linker-removed");
    // Signed arithmetic may start at an interior label and return to byte zero.
    auto interior = raw;
    testing::put32(interior, symbols + 2 * 18 + 8, 2);
    testing::put32(interior, payload + 12, 0xfffffffe);
    const auto signed_record = detail::inspect_import_descriptor(interior);
    need(signed_record && signed_record->library == "KERNEL32.dll",
         "Valid signed descriptor addend did not resolve to the DLL name");
}
void ordinary_refusal()
{
    const auto image = parse_pe(testing::SyntheticPe{}.build());
    auto project = mapping(image);
    const auto captured = library(true, true);
    const auto summary = rename_imports(project, image, captured, "reviewed.lib");
    need(summary.renamed == 2 && summary.unmatched == 1, "Ordinary refused member blocked valid evidence");
}
// The libraries of Watcom 10.5 have the DLL in front of the descriptor's name.
void descriptor_after_the_library()
{
    const auto renamed = [](const std::string& used, const std::string& defined) {
        std::vector<std::byte> bytes;
        for (auto c : std::string_view("!<arch>\n")) bytes.push_back(std::byte(static_cast<unsigned char>(c)));
        testing::archive_append(bytes, "first.obj/", testing::long_import_fixture("__imp__GetStdHandle@4", "GetStdHandle", used));
        testing::archive_append(bytes, "second.obj/", testing::long_import_fixture("__imp__ExitProcess@4", "ExitProcess", used));
        testing::archive_append(bytes, "descriptor.obj/", testing::import_descriptor_fixture("KERNEL32.dll", defined));
        const auto image = parse_pe(testing::SyntheticPe{}.build());
        auto project = mapping(image);
        return rename_imports(project, image, d::parse_archive(bytes), "reviewed.lib").renamed;
    };
    need(renamed("KERNEL32_IMPORT_DESCRIPTOR", "KERNEL32_IMPORT_DESCRIPTOR") == 2, "Watcom 10.5's descriptor isn't read");
    need(renamed("KERNEL32_IMPORT_DESCRIPTOR", "USER32_IMPORT_DESCRIPTOR") == 0, "The descriptor of another library was used");
    need(renamed("NULL_IMPORT_DESCRIPTOR", "NULL_IMPORT_DESCRIPTOR") == 0, "The end of the import table was read as a library");
}
void observer_refusals(std::string_view phase)
{
    const auto image = parse_pe(testing::SyntheticPe{}.build());
    const auto captured = library();
    for (unsigned kind = 0; kind != 4; ++kind) {
        auto project = mapping(image);
        const auto before = fingerprint(project);
        NativeTaskControl control;
        bool ran = false;
        control.progress = [&](const auto& update) {
            if (update.phase != phase)
                return;
            ran = true;
            if (kind == 0)
                throw ValidationError("observer-validation-sentinel");
            if (kind == 1)
                throw ExportLimitError("observer-limit-sentinel");
            if (kind == 2)
                throw std::runtime_error("observer-runtime-sentinel");
            throw std::bad_alloc();
        };
        bool propagated = false;
        unsigned observed_kind = 4;
        try {
            (void)rename_imports(project, image, captured, "reviewed.lib", &control);
        } catch (const ExportLimitError& error) {
            observed_kind = 1;
            propagated = std::string_view(error.what()) == "observer-limit-sentinel";
        } catch (const ValidationError& error) {
            observed_kind = 0;
            propagated = std::string_view(error.what()) == "observer-validation-sentinel";
        } catch (const std::bad_alloc&) {
            observed_kind = 3;
            propagated = true;
        } catch (const std::runtime_error& error) {
            observed_kind = 2;
            propagated = std::string_view(error.what()) == "observer-runtime-sentinel";
        }
        need(ran && propagated && observed_kind == kind,
             "Archive member observer exception was swallowed or changed type");
        need(fingerprint(project) == before, "Observer refusal partially edited the draft");
    }
    auto project = mapping(image);
    std::stop_source stop;
    NativeTaskControl control{stop.get_token()};
    control.progress = [&](const auto& update) {
        if (update.phase == phase)
            stop.request_stop();
    };
    const auto before = fingerprint(project);
    bool cancelled = false;
    try {
        (void)rename_imports(project, image, captured, "reviewed.lib", &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled && fingerprint(project) == before, "Cancellation edited the draft or was ignored");
}
void changed_image_context(std::string_view phase)
{
    const auto image = parse_pe(testing::SyntheticPe{}.build());
    const auto captured = library();
    for (unsigned kind = 0; kind != 3; ++kind) {
        auto project = mapping(image);
        const auto before = fingerprint(project);
        bool changed = false;
        NativeTaskControl control;
        control.progress = [&](const auto& update) {
            if (update.phase != phase || changed)
                return;
            changed = true;
            if (kind == 0)
                project.image.sha256.assign(64, '0');
            if (kind == 1)
                project.image.image_base += 4096;
            if (kind == 2)
                project.image.image_size += 4096;
        };
        bool refused = false;
        try {
            (void)rename_imports(project, image, captured, "reviewed.lib", &control);
        } catch (const ValidationError& error) {
            refused = std::string_view(error.what()).find("changed while the import library was being read") != std::string_view::npos;
        }
        need(changed && refused && fingerprint(project) == before,
             "Callback retargeted the draft image without refusing naming");
        // An already mismatched geometry must fail before member callbacks.
        bool observed = false;
        control.progress = [&](const auto&) { observed = true; };
        refused = false;
        try {
            (void)rename_imports(project, image, captured, "reviewed.lib", &control);
        } catch (const ValidationError&) {
            refused = true;
        }
        need(refused && !observed && fingerprint(project) == before, "Mismatched image context reached callbacks");
    }
}
void owned_inputs(std::string_view phase)
{
    auto image = parse_pe(testing::SyntheticPe{}.build());
    auto project = mapping(image);
    auto captured = library();
    const auto old_sha = captured.sha256(), member = captured.members()[1].identity;
    std::string label = "The explicit reviewed archive label";
    const auto expected_label = label;
    NativeTaskControl control;
    bool replaced = false;
    control.progress = [&](const auto& update) {
        if (update.phase != phase || replaced)
            return;
        replaced = true;
        captured = library(false);
        image = parse_pe(testing::SyntheticPe{false, false, false}.build());
        std::fill(label.begin(), label.end(), 'X');
        control = {};
    };
    const auto summary = rename_imports(project, image, captured, label, &control);
    need(replaced && summary.renamed == 2 && summary.library_sha256 == old_sha &&
             summary.imports.at(1).member == member,
         "Naming borrowed replaced archive/member/image context");
    const auto source = derived_id(project.image.sha256, "source", "import-names:" + old_sha);
    bool recorded = false;
    for (const auto& table : project.extra_tables)
        if (table.path == "sources.csv")
            for (const auto& row : table.rows)
                if (row.at(0) == source)
                    recorded = row.at(1) == expected_label + "#import-names" && row.at(2) == old_sha;
    need(recorded, "Naming borrowed a mutated label or image identity");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"descriptor_records", descriptor_records},
        {"ordinary_refusal", ordinary_refusal},
        {"descriptor_after_the_library", descriptor_after_the_library},
        {"observer_refusals", [] { for (std::string_view phase : {"diff-coff-parse", "import-descriptor-owned"}) {
            observer_refusals(phase);
            changed_image_context(phase);
            owned_inputs(phase);
        } }},
    });
}
