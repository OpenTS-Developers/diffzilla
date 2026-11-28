#include "switch_storage_analysis.hpp"
#include "allocation_counter.hpp"
#include "synthetic_pe.hpp"
#include <algorithm>
#include <iostream>
#include <limits>
#include <stop_token>
#include "test_case.hpp"
#ifdef _MSC_VER
#include <crtdbg.h>
#endif

using namespace diffzilla;
using namespace diffzilla::detail;
namespace
{
using ::diffzilla::test::require;
template <class F> void rejects(F&& action, std::string_view message = {})
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        action();
    } catch (const ValidationError& error) {
        require(message.empty() || std::string_view(error.what()).find(message) != std::string_view::npos,
                error.what());
        return;
    }
    throw std::runtime_error("Expected refusal: " + std::string(message));
}
struct Fixture {
    PeImage image;
    FunctionSwitchStorage storage;
    std::vector<SwitchDispatch> dispatches;
};
Fixture fixture()
{
    testing::SyntheticPe shape;
    shape.imports = false;
    auto bytes = shape.build();
    const unsigned char code[] = {0x8b, 0x44, 0x24, 0x04,                   // MOV EAX,[ESP+4]
                                  0x83, 0xf8, 0x01,                         // CMP EAX,1
                                  0x77, 0x0d,                               // JA default
                                  0xff, 0x24, 0x85, 0x20, 0x10, 0x40, 0x00, // JMP [EAX*4+0x401020]
                                  0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3,       // case: MOV EAX,42; RET
                                  0x31, 0xc0, 0xc3};                        // default: XOR EAX,EAX; RET
    for (std::size_t i = 0; i < sizeof(code); ++i)
        bytes.at(0x200 + i) = std::byte{code[i]};
    std::fill(bytes.begin() + 0x219, bytes.begin() + 0x220, std::byte{0x90});
    testing::put32(bytes, 0x220, 0x401010);
    testing::put32(bytes, 0x224, 0x401010);
    FunctionSwitchStorage storage;
    storage.function_id = "function";
    storage.start = Rva{0x1000};
    storage.executable_size = storage.owner_size = sizeof(code);
    storage.storage_end = 0x1028;
    storage.version = 2;
    storage.ranges = {{FunctionStorageRangeKind::Executable, Rva{0x1000}, sizeof(code), "function", {}},
                      {FunctionStorageRangeKind::Padding, Rva{0x1019}, 7, {}, {}},
                      {FunctionStorageRangeKind::Pointer, Rva{0x1020}, 8, "table", {}}};
    return {parse_pe(std::move(bytes)),
            std::move(storage),
            {{"dispatch", Rva{0x100c}, Rva{0x1020}, 2, {Rva{0x1010}, Rva{0x1010}}}}};
}
PostLinkPatchSet capture(const PeImage& image, Rva at, std::uint64_t size, std::optional<std::vector<std::byte>> bytes)
{
    const PostLinkPatch patch{"patch", PostLinkLocation::Rva, at.value,
                              size,    std::move(bytes),      "Synthetic compiler bytes"};
    return capture_post_link_patches(image, image.sha256(), std::span(&patch, 1));
}
SwitchAnalysisResult analyze(const Fixture& f, const PostLinkPatchSet* compiler, bool comparison,
                             SwitchProofBudget& budget)
{
    return comparison ? prove_comparison_storage_code(f.image, f.storage, f.dispatches, {}, budget, compiler)
                      : prove_switch_storage_code(f.image, f.storage, f.dispatches, {}, budget, compiler);
}
void decoders()
{
    const auto baseline = fixture();
    const auto compiler_code = baseline.image.read(baseline.storage.start, baseline.storage.executable_size);
    auto changed = fixture();
    auto bytes = std::vector<std::byte>(changed.image.bytes().begin(), changed.image.bytes().end());
    bytes.at(0x200) = std::byte{0xcc}; // Runtime patch invalidates both proof grammars.
    changed.image = parse_pe(std::move(bytes));
    const auto runtime_hash = changed.image.sha256();
    const auto compiler = capture(changed.image, Rva{0x1000}, compiler_code.size(), compiler_code);
    for (const bool comparison : {false, true}) {
        SwitchProofBudget raw_budget, restored_budget, original_budget;
        rejects([&] { (void)analyze(changed, nullptr, comparison, raw_budget); });
        const auto original = analyze(baseline, nullptr, comparison, original_budget);
        const auto restored = analyze(changed, &compiler, comparison, restored_budget);
        require(original.heads == restored.heads && restored.heads.size() == 8,
                "Compiler replay changed instruction boundaries");
        for (const auto& [at, fact] : original.instructions) {
            const auto& actual = restored.instructions.at(at).instruction;
            require(actual.mnemonic == fact.instruction.mnemonic && actual.length == fact.instruction.length &&
                        actual.raw.disp.value == fact.instruction.raw.disp.value,
                    "Compiler replay changed decoded instruction");
        }
        require(!restored.heads.contains(0x1020), "Pointer storage was decoded as executable code");
    }
    require(changed.image.sha256() == runtime_hash && changed.image.read(Rva{0x1000}, 1)[0] == std::byte{0xcc},
            "Compiler replay modified original image");

    // Comparison-only ownership still makes no claim about the index domain.
    const auto too_wide = capture(baseline.image, Rva{0x1006}, 1, std::vector{std::byte{0x7f}});
    SwitchProofBudget strict_budget, comparison_budget;
    rejects([&] { (void)analyze(baseline, &too_wide, false, strict_budget); }, "unsigned pointer bounds");
    (void)analyze(baseline, &too_wide, true, comparison_budget);
    const auto selector_write =
        capture(baseline.image, Rva{0x1000}, 4,
                std::vector{std::byte{0x8e}, std::byte{0xd8}, std::byte{0x90}, std::byte{0x90}});
    for (const bool comparison : {false, true}) {
        SwitchProofBudget budget;
        rejects([&] { (void)analyze(baseline, &selector_write, comparison, budget); }, "segment selector write");
    }
    const auto unknown = capture(baseline.image, Rva{0x1006}, 1, std::nullopt);
    const auto disjoint_unknown = capture(baseline.image, Rva{0x1020}, 1, std::nullopt);
    for (const bool comparison : {false, true}) {
        SwitchProofBudget refused_budget, disjoint_budget;
        rejects([&] { (void)analyze(baseline, &unknown, comparison, refused_budget); }, "unknown preimage");
        (void)analyze(baseline, &disjoint_unknown, comparison, disjoint_budget);
    }
    // These lower-level decoders do not validate table payloads/padding; callers
    // must replay their canonical fields and strict range grammar separately.
    const std::byte mov_eax_eax[] = {std::byte{0x8b}, std::byte{0xc0}};
    require(!strict_storage_padding(mov_eax_eax) && comparison_padding(mov_eax_eax),
            "Strict and comparison-only padding grammars were merged");
    const auto encoded = [](std::initializer_list<unsigned> values) {
        std::vector<std::byte> result;
        for (const auto value : values) result.push_back(static_cast<std::byte>(value));
        return result;
    };
    for (const auto& fill : {encoded({0x8d, 0x49, 0x00}), encoded({0x8d, 0x64, 0x24, 0x00}), encoded({0x8d, 0x9b, 0, 0, 0, 0}),
             encoded({0x8d, 0xa4, 0x24, 0, 0, 0, 0}), encoded({0x90, 0x8d, 0x49, 0x00, 0x8b, 0xc0})})
        require(!strict_storage_padding(fill) && comparison_padding(fill), "A compiler's alignment fill was refused or made strict");
    for (const auto& code : {encoded({0x8d, 0x49, 0x01}), encoded({0x8d, 0x49}), encoded({0x8d, 0x41, 0x00}), encoded({0x8d, 0x9b, 0, 0, 0, 1})})
        require(!comparison_padding(code), "An instruction with an effect was read as alignment fill");
}
void reader_admission()
{
    auto f = fixture();
    auto bytes = std::vector<std::byte>(f.image.bytes().begin(), f.image.bytes().end());
    bytes.resize(16u * 1024 * 1024);
    f.image = parse_pe(std::move(bytes));
    const auto expected = f.image.read(Rva{0x1000}, f.storage.executable_size);
    const auto compiler = capture(f.image, Rva{0x1000}, expected.size(), expected);
    NativeTaskControl control;
    unsigned observers = 0;
    control.progress = [&](const auto&) { ++observers; };
    SwitchProofBudget budget;
    budget.control = &control;
    benchmark::begin_allocations();
    const auto actual = read_storage_proof_bytes(f.image, &compiler, Rva{0x1000}, expected.size(), budget);
    const auto traffic = benchmark::end_allocations();
    require(actual == expected && traffic.largest_request < 1024 * 1024, "Storage read cloned image or changed bytes");
    require(budget.staging == expected.size() && budget.staging_peak > budget.staging && budget.retained == 0,
            "Temporary read admission escaped or output admission was released");
    require(observers == 0, "Byte reader invoked observers with borrowed inputs");
    SwitchProofBudget raw;
    require(read_storage_proof_bytes(f.image, nullptr, Rva{0x1000}, expected.size(), raw) == expected &&
                raw.staging == expected.size(),
            "Raw byte path changed");

    SwitchProofBudget lower;
    lower.staging_limit = expected.size() + 4095;
    rejects([&] { (void)read_storage_proof_bytes(f.image, &compiler, Rva{0x1000}, expected.size(), lower); },
            "admission");
    require(lower.staging == expected.size(), "Refused temporary reservation leaked");
    SwitchProofBudget huge;
    rejects([&] {
        (void)read_storage_proof_bytes(f.image, &compiler, Rva{0x1000}, std::numeric_limits<std::uint64_t>::max(),
                                       huge);
    });
    SwitchProofBudget no_backing;
    rejects([&] { (void)read_storage_proof_bytes(f.image, &compiler, Rva{0x1300}, 1, no_backing); });
    const auto unknown = capture(f.image, Rva{0x1010}, 1, std::nullopt);
    SwitchProofBudget disjoint, intersected;
    require(read_storage_proof_bytes(f.image, &unknown, Rva{0x1000}, 4, disjoint) == f.image.read(Rva{0x1000}, 4),
            "Disjoint unknown range affected known read");
    rejects([&] { (void)read_storage_proof_bytes(f.image, &unknown, Rva{0x100f}, 2, intersected); },
            "unknown preimage");

    auto different_bytes = std::vector<std::byte>(f.image.bytes().begin(), f.image.bytes().end());
    different_bytes.back() = std::byte{1};
    const auto different = parse_pe(std::move(different_bytes));
    SwitchProofBudget mismatch;
    rejects([&] { (void)read_storage_proof_bytes(different, &compiler, Rva{0x1000}, 4, mismatch); }, "different image");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl cancelled;
    cancelled.stop_token = stop.get_token();
    for (const auto* source : {static_cast<const PostLinkPatchSet*>(nullptr), &compiler}) {
        SwitchProofBudget stopped;
        stopped.control = &cancelled;
        bool refused = false;
        try {
            (void)read_storage_proof_bytes(f.image, source, Rva{0x1000}, 4, stopped);
        } catch (const TaskCancelled&) {
            refused = true;
        }
        require(refused && stopped.staging == 0, "Cancelled read allocated or failed to stop");
    }
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"decoders", decoders},
        {"reader_admission", reader_admission},
    });
}
