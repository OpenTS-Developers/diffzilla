#pragma once
#include "code_metadata.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/reference.hpp"

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace diffzilla::detail {

// A field in code that holds an address: where it is, how it is encoded, the
// address it holds now, and why it was proposed.
struct CodeField {
    std::uint32_t source = 0;
    RelocationKind kind = RelocationKind::Dir32;
    std::uint32_t observed = 0;
    bool absolute = false;
    std::string detail;
};

// One span of code to decode, and where its fields may lie.
struct CodeFieldRequest {
    // Decoding starts at begin and stays inside [begin, end).
    std::uint32_t begin = 0;
    std::uint64_t end = 0;
    // A field is proposed only when its four bytes lie inside [fields_begin, fields_end).
    std::uint64_t fields_begin = 0;
    std::uint64_t fields_end = 0;
    // Names the span in notes.
    std::string_view label;
    // Named function starts inside the span, ascending and unique.
    std::span<const std::uint32_t> starts;
    // Further decoding roots after begin.
    std::vector<Rva> roots;
    // Not empty: an fs:[0] operand is proposed as __except_list, and this names why.
    std::string_view seh;
    // Instructions decoded before this span, for progress only.
    std::size_t instructions_before = 0;
    // How many notes to keep. Later notes are only counted.
    std::size_t note_room = static_cast<std::size_t>(-1);
};

struct CodeFieldResult {
    std::vector<CodeField> fields;
    std::vector<std::string> notes;
    // Notes that did not fit in the request's room.
    std::size_t notes_omitted = 0;
    std::size_t instructions = 0;
    // Immediate operands that point into the image where the binder finds nothing.
    std::size_t unmapped = 0;
    // The analysis reached a resource ceiling. Nothing else is filled in then.
    bool limited = false;
};

// Decodes one span of code and proposes every field in it that holds an
// address. The scanner stores these fields; a comparison reads them. The
// binder decides whether an immediate operand points at something named.
CodeFieldResult propose_code_fields(const ProjectReadView& model, const PeImage& image,
                                    const CodeFieldRequest& request, const ReferenceBinder& binder,
                                    std::shared_ptr<const CodeMetadataIndex> metadata,
                                    const NativeTaskControl* control = nullptr);

} // namespace diffzilla::detail
