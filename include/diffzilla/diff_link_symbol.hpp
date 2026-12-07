#pragma once
#include <cstdint>
#include "diffzilla/diff_link_objects.hpp"
namespace diffzilla::diff
{
// One symbol's bytes and fields are bounded; what it keeps of the whole link grows with the project.
struct LinkSymbolLimits {
    std::size_t retained_bytes = SIZE_MAX;
    std::size_t initialized_bytes = 64 * 1024 * 1024, fields = 100000;
};
struct LinkedSymbolCapture {
    SymbolInput input;
    std::string input_id, object_sha256, map_sha256, image_sha256;
    std::size_t object_index = 0, symbol_index = 0;
    std::optional<std::uint32_t> rva, file_offset;
    std::uint64_t literal_equal = 0, literal_different = 0;
    std::size_t verified_fields = 0, unavailable_fields = 0, thunk_fields = 0;
    bool payload_available = false;
};
// The extent comes only from the captured COFF/type/control-flow evidence.
// Bytes come from the actual linked image. Verified equations and accepted
// image-bound entry redirects become symbolic; unknown fields remain numeric.
// An optional enriched prototype must retain the identical raw COFF hash.
// Missing placement/backing is explicit, never filled from the input object.
LinkedSymbolCapture read_linked_symbol(const LinkObjectEvidence&, const PeImage&, std::size_t input, std::size_t symbol,
                                       LinkSymbolLimits = {}, const NativeTaskControl* = nullptr,
                                       const Object* type_prototype = nullptr, std::uint32_t lead = 0);
} // namespace diffzilla::diff
