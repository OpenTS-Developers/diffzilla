#pragma once
#include "diffzilla/image.hpp"
#include "diffzilla/diff_pe_imports.hpp"
#include "diffzilla/task.hpp"
#include <memory>
namespace diffzilla::diff
{
struct LinkThunkLimits {
    std::size_t input_bytes = 128 * 1024 * 1024, retained_bytes = 512 * 1024 * 1024;
    std::size_t metadata_bytes = 64 * 1024 * 1024, sections = 4096;
    std::size_t imports = 65536, descriptors = 4096, work = 4000000, hops = 16;
};
enum class ThunkStepKind { Relative32, Relative8, IndirectIat };
enum class ThunkStop {
    Body,
    Import,
    MissingCode,
    OutsideImage,
    Cycle,
    HopLimit,
    MissingImport,
    AmbiguousImport,
    ImportUnavailable
};
enum class ThunkRelation { SameEntry, ActualToExpected, ExpectedToActual, SameImportSlot, Different, Unresolved };
std::string_view thunk_step_name(ThunkStepKind) noexcept;
std::string_view thunk_stop_name(ThunkStop) noexcept;
std::string_view thunk_relation_name(ThunkRelation) noexcept;
struct LinkThunkStep {
    ThunkStepKind kind = ThunkStepKind::Relative32;
    std::uint32_t source_rva = 0, destination_rva = 0;
    std::uint8_t size = 0;
};
struct LinkThunkImport {
    std::uint32_t slot_rva = 0, descriptor_rva = 0, lookup_rva = 0;
    std::string library, name;
    std::optional<std::uint16_t> ordinal;
    std::optional<std::uint32_t> bound_value; // Opaque IAT word, including storage aliases; never a traced destination.
    std::uint16_t hint = 0;
    PeImportIdentityBasis identity_basis = PeImportIdentityBasis::OpaqueIat;
};
struct LinkThunkPath {
    std::uint32_t start_rva = 0, terminal_rva = 0;
    ThunkStop stop = ThunkStop::MissingCode;
    std::vector<LinkThunkStep> steps;
    std::optional<LinkThunkImport> imported;
};
struct LinkThunkEquivalenceData;
class LinkThunkEquivalence
{
  public:
    LinkThunkEquivalence(const LinkThunkEquivalence&) = default;
    LinkThunkEquivalence& operator=(const LinkThunkEquivalence&) = default;
    const std::string& image_sha256() const noexcept;
    const LinkThunkPath& actual() const noexcept;
    const LinkThunkPath& expected() const noexcept;
    const std::string& import_problem() const noexcept;
    ThunkRelation relation() const noexcept;
    bool equivalent() const noexcept;
    std::size_t retained_bytes() const noexcept;

  private:
    explicit LinkThunkEquivalence(std::shared_ptr<const LinkThunkEquivalenceData> data) : data_(std::move(data)) {}
    std::shared_ptr<const LinkThunkEquivalenceData> data_;
    friend class LinkThunkImage;
};
struct LinkThunkImageData;
class LinkThunkImage
{
  public:
    LinkThunkImage(const LinkThunkImage&) = default;
    LinkThunkImage& operator=(const LinkThunkImage&) = default;
    const std::string& image_sha256() const noexcept;
    const std::string& import_problem() const noexcept;
    std::size_t import_slots() const noexcept;
    std::size_t retained_bytes() const noexcept;
    LinkThunkEquivalence compare(std::uint32_t actual_rva, std::uint32_t expected_rva,
                                 const NativeTaskControl* = nullptr) const;

  private:
    explicit LinkThunkImage(std::shared_ptr<const LinkThunkImageData> data) : data_(std::move(data)) {}
    std::shared_ptr<const LinkThunkImageData> data_;
    friend LinkThunkImage capture_link_thunks(const PeImage&, LinkThunkLimits, const NativeTaskControl*);
};
// Captures bytes before callbacks. Traces only initialized executable E9/EB and
// bare FF25 instructions. Imports come from bounded PE declarations, never the
// file's IAT word as a guessed runtime destination. Distinct IAT slots and
// distinct declared entries which merely share a tail do not become identical.
LinkThunkImage capture_link_thunks(const PeImage&, LinkThunkLimits = {}, const NativeTaskControl* = nullptr);

struct OriginalCallJump {
    Rva call_target, jump_destination;
};
// Read one direct transfer from an original call's physical target. The
// displayed call bytes must agree with the PE. This is neither symbol identity
// nor a claim about who emitted the jump or what happens at its destination.
std::optional<OriginalCallJump> inspect_original_call_jump(const PeImage&, Rva call,
                                                          std::span<const std::byte> displayed_call);

// Byte evidence for a possible incremental-link table, not linker provenance.
// The half-open slot range excludes its leading and trailing INT3 padding.
class IncrementalLinkTableCandidate {
public:
    ImageRange slot_range() const noexcept { return slots_; }
    std::size_t slot_count() const noexcept { return destinations_.size(); }
    std::span<const Rva> destinations() const noexcept { return destinations_; } // One per slot, in slot order.
    std::size_t distinct_destinations() const noexcept { return distinct_destinations_; }
    std::uint32_t leading_padding() const noexcept { return slots_.start.value - section_.start.value; }
    std::uint32_t trailing_padding() const noexcept { return code_start_ - static_cast<std::uint32_t>(slots_.end); }
    std::optional<Rva> destination_at(Rva slot) const noexcept;
    // Bounded lookup of a physical call and slot in the same .text, against the
    // image that supplied the candidate and the bytes displayed for the call.
    std::optional<OriginalCallJump> inspect_call(const PeImage&, Rva call,
                                                 std::span<const std::byte> displayed_call) const;
private:
    IncrementalLinkTableCandidate() = default;
    friend std::optional<IncrementalLinkTableCandidate> detect_incremental_link_table(const PeImage&);
    ImageRange section_, slots_;
    std::uint32_t raw_offset_ = 0, code_start_ = 0;
    std::string image_sha256_;
    std::vector<Rva> destinations_;
    std::size_t distinct_destinations_ = 0;
};
// PE32/i386 only. A single bounded executable .text prefix, with padding on
// both ends and multiple distinct destinations in later backed .text.
std::optional<IncrementalLinkTableCandidate> detect_incremental_link_table(const PeImage&);
} // namespace diffzilla::diff
