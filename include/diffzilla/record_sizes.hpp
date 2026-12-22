#pragma once
#include "diffzilla/edit.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/project.hpp"

namespace diffzilla
{
enum class RecordSizeStatus { Sized, Current, Conflict, Refused };
std::string_view record_size_status(RecordSizeStatus) noexcept;

struct RecordSizeResult {
    StableId symbol;
    std::string name;
    std::uint64_t size = 0;                // the profile's record size, when established
    std::optional<std::uint64_t> mapped;   // the size the mapping already declares
    RecordSizeStatus status = RecordSizeStatus::Refused;
    std::string reason;
};
struct RecordSizeSummary {
    std::string profile;
    std::vector<RecordSizeResult> records;
    std::size_t sized = 0, current = 0, conflicts = 0, refused = 0;
};

// Reviews fixed-size MSVC RTTI records (R1 base class descriptor, R3 class
// hierarchy descriptor, R4 complete object locator) against the project's
// msvc5/msvc6 profile and the original image. An unsized record whose profile
// extent fits its allocation, the next symbol and every captured reference is
// proposed; a declared size is current or a conflict and is never changed.
// R0, R2 and vtable lengths are never guessed.
RecordSizeSummary review_record_sizes(const ProjectReadView& model, const PeImage& image, const Listing& listing,
                                      std::string_view module_id = {}, const NativeTaskControl* control = nullptr);
// Applies the proposed sizes with one record-size evidence row each. Records
// whose mapped size changed since review are refused.
void apply_record_sizes(Project& draft, const PeImage& image, const RecordSizeSummary& summary);
// The same as one undo step. It renews no storage proof: when a size makes one stale, the error
// lists the records and says how to set their sizes instead.
bool apply_record_sizes(ProjectEditor& editor, const PeImage& image, const RecordSizeSummary& summary);
std::string record_sizes_report(const RecordSizeSummary&);
} // namespace diffzilla
