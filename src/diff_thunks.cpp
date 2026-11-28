#include "diff_shared_input_limit.hpp"
#include "diffzilla/diff_thunks.hpp"
#include "diffzilla/diff_pe_imports.hpp"
#include <Zydis/Zydis.h>
#include <algorithm>
#include <array>
#include <map>
namespace diffzilla::diff
{
namespace
{
void need(bool value, const char* reason)
{
    if (!value)
        throw ValidationError(std::string("Link thunks: ") + reason);
}
void limit(bool value, const char* reason)
{
    if (!value)
        throw ExportLimitError(std::string("Link thunks: ") + reason);
}
struct Region {
    std::uint32_t begin = 0, file = 0;
    std::uint64_t end = 0;
    bool executable = false;
};
struct Imported {
    LinkThunkImport value;
    bool ambiguous = false;
};
} // namespace
struct LinkThunkImageData {
    explicit LinkThunkImageData(const PeImage& source) : image(source) {}
    PeImage image;
    LinkThunkLimits limits;
    std::vector<Region> backing;
    std::map<std::uint32_t, Imported> imports;
    std::string import_problem;
    std::size_t retained = 0;
};
struct LinkThunkEquivalenceData {
    std::string image, import_problem;
    LinkThunkPath actual, expected;
    ThunkRelation relation = ThunkRelation::Unresolved;
    std::size_t retained = 0;
};
namespace
{
const Region* region_at(const std::vector<Region>& regions, std::uint32_t rva, std::size_t size)
{
    const auto at = std::upper_bound(regions.begin(), regions.end(), rva,
                                     [](auto value, const auto& r) { return value < r.begin; });
    if (at == regions.begin())
        return nullptr;
    const auto& candidate = *std::prev(at);
    return rva >= candidate.begin && std::uint64_t{rva} + size <= candidate.end ? &candidate : nullptr;
}
std::optional<std::uint32_t> backing(const LinkThunkImageData& d, std::uint32_t rva, std::size_t size,
                                     bool executable = false)
{
    const auto* r = region_at(d.backing, rva, size);
    if (!r || (executable && !r->executable))
        return {};
    return r->file + rva - r->begin;
}
std::uint32_t raw_word(const PeImage& image, std::uint32_t at)
{
    std::uint32_t out = 0;
    for (unsigned n = 0; n != 4; ++n)
        out |= std::to_integer<std::uint32_t>(image.bytes()[at + n]) << (8 * n);
    return out;
}
void imports(LinkThunkImageData& d, std::size_t& metadata, const NativeTaskControl* control)
{
    const auto before = metadata;
    const auto directory = d.image.directory(ImageDirectory::Import);
    if (!directory.rva && !directory.size)
        return;
    const auto refuse = [&](std::string problem) {
        metadata = before;
        d.import_problem = std::move(problem);
    };
    // The source supplied by the caller, the private thunk image and the
    // inspector's temporary owned image can coexist during this one capture.
    const auto image_peak = 3ull * d.image.bytes().size();
    if (image_peak + metadata >= d.limits.retained_bytes) {
        refuse("Link thunks: reading imports would exceed the memory limit" DIFFZILLA_SHARED_INPUT_LIMIT);
        return;
    }
    const auto available =
        std::min<std::uint64_t>(d.limits.metadata_bytes - metadata, d.limits.retained_bytes - image_peak - metadata);
    if (available < 16384) {
        refuse("Link thunks: import metadata budget is unavailable");
        return;
    }
    PeImportLimits limits;
    limits.input_bytes = d.limits.input_bytes;
    limits.retained_bytes = static_cast<std::size_t>(available);
    limits.sections = d.limits.sections;
    limits.entries = d.limits.imports;
    limits.descriptors = d.limits.descriptors;
    limits.name_bytes = 512;
    limits.work = d.limits.work;
    const auto captured = inspect_pe_imports(d.image, limits, control);
    metadata += captured.retained_bytes();
    const auto& normal = captured.normal();
    if (normal.state != PeImportState::Complete && normal.state != PeImportState::NotPresent) {
        refuse("Link thunks: " + normal.problem);
        return;
    }
    std::map<std::uint32_t, Imported> catalog;
    for (const auto& descriptor : normal.descriptors)
        for (const auto& symbol : descriptor.symbols) {
            detail::task_checkpoint(control);
            LinkThunkImport imported;
            imported.slot_rva = symbol.iat_rva;
            imported.descriptor_rva = descriptor.rva;
            imported.lookup_rva = symbol.lookup_entry_rva;
            imported.library = descriptor.library;
            imported.identity_basis = symbol.identity_basis;
            if (symbol.kind == PeImportedSymbolKind::Unknown)
                imported.bound_value = symbol.iat_value;
            else {
                imported.name = symbol.name;
                imported.ordinal = symbol.ordinal;
                imported.hint = symbol.hint.value_or(0);
            }
            const auto charge = 2 * sizeof(Imported) + 256 + 4 * (imported.library.size() + imported.name.size());
            if (charge > d.limits.metadata_bytes - metadata ||
                2ull * d.image.bytes().size() + metadata + charge > d.limits.retained_bytes) {
                refuse("Link thunks: import catalog retention budget exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
                return;
            }
            metadata += charge;
            auto [at, inserted] = catalog.emplace(imported.slot_rva, Imported{std::move(imported), false});
            if (!inserted)
                at->second.ambiguous = true;
        }
    // Only the slot catalog remains after this function. Admission above
    // includes the immutable source records while the catalog is constructed.
    metadata -= captured.retained_bytes();
    d.imports.swap(catalog);
}
LinkThunkPath walk(const LinkThunkImageData& d, std::uint32_t start, std::optional<std::uint32_t> stop,
                   const NativeTaskControl* control)
{
    LinkThunkPath out;
    out.start_rva = out.terminal_rva = start;
    std::vector<std::uint32_t> visited;
    for (;;) {
        detail::task_checkpoint(control);
        const auto pc = out.terminal_rva;
        if (pc >= d.image.image_size()) {
            out.stop = ThunkStop::OutsideImage;
            return out;
        }
        const auto at = backing(d, pc, 1, true);
        if (!at) {
            out.stop = ThunkStop::MissingCode;
            return out;
        }
        if (stop && pc == *stop) {
            out.stop = ThunkStop::Body;
            return out;
        }
        if (std::ranges::find(visited, pc) != visited.end()) {
            out.stop = ThunkStop::Cycle;
            return out;
        }
        visited.push_back(pc);
        const auto opcode = std::to_integer<unsigned>(d.image.bytes()[*at]);
        const bool relative = opcode == 0xe9 || opcode == 0xeb;
        const auto second = backing(d, pc, 2, true);
        const bool indirect = opcode == 0xff && second && d.image.bytes()[*second + 1] == std::byte{0x25};
        if (!relative && !indirect) {
            out.stop = ThunkStop::Body;
            return out;
        }
        if (out.steps.size() == d.limits.hops) {
            out.stop = ThunkStop::HopLimit;
            return out;
        }
        const auto size = opcode == 0xe9 ? 5u : opcode == 0xeb ? 2u : 6u;
        const auto full = backing(d, pc, size, true);
        if (!full) {
            out.stop = ThunkStop::MissingCode;
            return out;
        }
        if (relative) {
            const auto raw =
                opcode == 0xe9 ? raw_word(d.image, *full + 1) : std::to_integer<unsigned>(d.image.bytes()[*full + 1]);
            const auto displacement = opcode == 0xe9 ? std::int64_t{raw} - ((raw & 0x80000000u) ? (1ll << 32) : 0)
                                                     : std::int64_t{raw} - ((raw & 0x80u) ? 256 : 0);
            const auto value =
                static_cast<std::uint32_t>(std::int64_t{d.image.image_base()} + pc + size + displacement);
            if (value < d.image.image_base() || value - d.image.image_base() >= d.image.image_size()) {
                out.stop = ThunkStop::OutsideImage;
                return out;
            }
            const auto destination = value - d.image.image_base();
            out.steps.push_back({opcode == 0xe9 ? ThunkStepKind::Relative32 : ThunkStepKind::Relative8, pc, destination,
                                 static_cast<std::uint8_t>(size)});
            out.terminal_rva = destination;
        } else {
            const auto value = raw_word(d.image, *full + 2);
            if (value < d.image.image_base() || value - d.image.image_base() >= d.image.image_size()) {
                out.stop = ThunkStop::OutsideImage;
                return out;
            }
            const auto slot = value - d.image.image_base();
            out.steps.push_back({ThunkStepKind::IndirectIat, pc, slot, 6});
            if (!d.import_problem.empty()) {
                out.stop = ThunkStop::ImportUnavailable;
                return out;
            }
            const auto found = d.imports.find(slot);
            if (found == d.imports.end()) {
                out.stop = ThunkStop::MissingImport;
                return out;
            }
            if (found->second.ambiguous) {
                out.stop = ThunkStop::AmbiguousImport;
                return out;
            }
            out.imported = found->second.value;
            out.stop = ThunkStop::Import;
            return out;
        }
    }
}
std::size_t path_bytes(const LinkThunkPath& p)
{
    auto n = 256 + p.steps.capacity() * sizeof(LinkThunkStep) * 2;
    if (p.imported)
        n += 2 * (p.imported->library.capacity() + p.imported->name.capacity()) + 256;
    return n;
}
} // namespace
std::string_view thunk_step_name(ThunkStepKind s) noexcept
{
    switch (s) {
    case ThunkStepKind::Relative32:
        return "jmp-rel32";
    case ThunkStepKind::Relative8:
        return "jmp-rel8";
    case ThunkStepKind::IndirectIat:
        return "jmp-iat";
    }
    return "unknown";
}
std::string_view thunk_stop_name(ThunkStop s) noexcept
{
    switch (s) {
    case ThunkStop::Body:
        return "code-entry";
    case ThunkStop::Import:
        return "declared-import";
    case ThunkStop::MissingCode:
        return "missing-executable-backing";
    case ThunkStop::OutsideImage:
        return "outside-image";
    case ThunkStop::Cycle:
        return "cycle";
    case ThunkStop::HopLimit:
        return "hop-limit";
    case ThunkStop::MissingImport:
        return "undeclared-iat-slot";
    case ThunkStop::AmbiguousImport:
        return "ambiguous-iat-slot";
    case ThunkStop::ImportUnavailable:
        return "imports-unavailable";
    }
    return "unknown";
}
std::string_view thunk_relation_name(ThunkRelation s) noexcept
{
    switch (s) {
    case ThunkRelation::SameEntry:
        return "same-entry";
    case ThunkRelation::ActualToExpected:
        return "actual-reaches-declared-entry";
    case ThunkRelation::ExpectedToActual:
        return "declared-entry-reaches-actual";
    case ThunkRelation::SameImportSlot:
        return "same-declared-iat-slot";
    case ThunkRelation::Different:
        return "different-entries";
    case ThunkRelation::Unresolved:
        return "unresolved-path";
    }
    return "unknown";
}
const std::string& LinkThunkImage::image_sha256() const noexcept { return data_->image.sha256(); }
const std::string& LinkThunkImage::import_problem() const noexcept { return data_->import_problem; }
std::size_t LinkThunkImage::import_slots() const noexcept { return data_->imports.size(); }
std::size_t LinkThunkImage::retained_bytes() const noexcept { return data_->retained; }
const std::string& LinkThunkEquivalence::image_sha256() const noexcept { return data_->image; }
const LinkThunkPath& LinkThunkEquivalence::actual() const noexcept { return data_->actual; }
const LinkThunkPath& LinkThunkEquivalence::expected() const noexcept { return data_->expected; }
const std::string& LinkThunkEquivalence::import_problem() const noexcept { return data_->import_problem; }
ThunkRelation LinkThunkEquivalence::relation() const noexcept { return data_->relation; }
bool LinkThunkEquivalence::equivalent() const noexcept
{
    return data_->relation != ThunkRelation::Different && data_->relation != ThunkRelation::Unresolved;
}
std::size_t LinkThunkEquivalence::retained_bytes() const noexcept { return data_->retained; }
LinkThunkImage capture_link_thunks(const PeImage& source, LinkThunkLimits limits, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(limits.input_bytes && limits.input_bytes <= 512 * 1024 * 1024 && limits.retained_bytes &&
             limits.retained_bytes <= 1024ull * 1024 * 1024 && limits.metadata_bytes >= 262144 &&
             limits.metadata_bytes <= 128 * 1024 * 1024 && limits.sections && limits.sections <= 4096 &&
             limits.imports && limits.imports <= 65536 && limits.descriptors && limits.descriptors <= 65536 &&
             limits.work && limits.work <= 8000000 && limits.hops && limits.hops <= 64,
         "invalid limits");
    need(!source.sha256().empty() && source.header_size() && source.header_size() <= source.bytes().size(),
         "image is not backed");
    limit(source.bytes().size() <= limits.input_bytes && source.sections().size() <= limits.sections,
          "input bound exceeded");
    std::size_t metadata = 262144 + source.sections().size() * 256;
    limit(metadata <= limits.metadata_bytes && 2ull * source.bytes().size() + metadata <= limits.retained_bytes,
          "The input exceeded its read limit" DIFFZILLA_SHARED_INPUT_LIMIT);
    auto out = std::make_shared<LinkThunkImageData>(source);
    out->limits = limits;
    detail::task_progress(control, "link-thunks-sealed", 0, 1);
    out->backing.push_back({0, 0, out->image.header_size(), false});
    for (const auto& s : out->image.sections()) {
        if (s.raw_size)
            out->backing.push_back(
                {s.rva, s.raw_offset, std::uint64_t{s.rva} + s.raw_size, bool(s.characteristics & 0x20000000)});
    }
    std::ranges::sort(out->backing, {}, &Region::begin);
    imports(*out, metadata, control);
    out->retained = out->image.bytes().size() + metadata;
    detail::task_progress(control, "link-thunks-ready", 1, 1);
    return LinkThunkImage(std::move(out));
}
LinkThunkEquivalence LinkThunkImage::compare(std::uint32_t actual, std::uint32_t expected,
                                             const NativeTaskControl* control) const
{
    const auto owner = data_;
    detail::task_checkpoint(control);
    auto out = std::make_shared<LinkThunkEquivalenceData>();
    out->image = owner->image.sha256();
    out->import_problem = owner->import_problem;
    detail::task_progress(control, "link-thunk-paths", 0, 2);
    out->actual = walk(*owner, actual, expected, control);
    if (out->actual.stop == ThunkStop::Body && out->actual.terminal_rva == expected) {
        out->expected.start_rva = out->expected.terminal_rva = expected;
        out->expected.stop = ThunkStop::Body;
        out->relation = actual == expected ? ThunkRelation::SameEntry : ThunkRelation::ActualToExpected;
    } else {
        out->expected = walk(*owner, expected, actual, control);
        if (out->expected.stop == ThunkStop::Body && out->expected.terminal_rva == actual) {
            out->actual = {};
            out->actual.start_rva = out->actual.terminal_rva = actual;
            out->actual.stop = ThunkStop::Body;
            out->relation = ThunkRelation::ExpectedToActual;
        } else if (out->actual.stop == ThunkStop::Import && out->expected.stop == ThunkStop::Import &&
                   out->actual.imported->slot_rva == out->expected.imported->slot_rva)
            out->relation = ThunkRelation::SameImportSlot;
        else if ((out->actual.stop == ThunkStop::Body || out->actual.stop == ThunkStop::Import) &&
                 (out->expected.stop == ThunkStop::Body || out->expected.stop == ThunkStop::Import))
            out->relation = ThunkRelation::Different;
    }
    out->retained = 512 + 2 * out->image.capacity() + 2 * out->import_problem.capacity() + path_bytes(out->actual) +
                    path_bytes(out->expected);
    detail::task_progress(control, "link-thunk-paths", 2, 2);
    return LinkThunkEquivalence(std::move(out));
}
namespace
{
constexpr auto code_flag = 0x20000000u;
constexpr std::uint32_t slot_size = 5;
constexpr std::size_t max_leading_padding = 32, max_trailing_padding = 4096, max_slots = 4096;
constexpr std::size_t min_slots = 8, min_destinations = 4;
constexpr auto int3 = std::byte{0xcc};

ImageRange backed_range(const ImageSection& section)
{
    return {Rva{section.rva}, std::uint64_t{section.rva} + std::min(section.raw_size, loaded_section_size(section))};
}
std::span<const std::byte> code_at(const PeImage& image, ImageRange region, std::uint32_t file, Rva at, std::size_t size)
{
    if (at.value < region.start.value || std::uint64_t{at.value} + size > region.end) return {};
    return image.bytes().subspan(std::uint64_t{file} + at.value - region.start.value, size);
}
std::optional<Rva> direct_x86(const PeImage& image, const ZydisDecoder& decoder, Rva address,
                             std::span<const std::byte> bytes, ZydisMnemonic mnemonic)
{
    if (bytes.empty()) return {};
    ZydisDecodedInstruction instruction{};
    std::array<ZydisDecodedOperand, ZYDIS_MAX_OPERAND_COUNT> operands{};
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, bytes.data(), bytes.size(), &instruction, operands.data())) ||
        instruction.length != bytes.size() || instruction.raw.prefix_count || instruction.mnemonic != mnemonic ||
        instruction.operand_count_visible != 1 || operands[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE ||
        !operands[0].imm.is_relative) return {};
    ZyanU64 va = 0;
    if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instruction, &operands[0],
                                              std::uint64_t{image.image_base()} + address.value, &va)) ||
        va < image.image_base() || va - image.image_base() >= image.image_size()) return {};
    return Rva{static_cast<std::uint32_t>(va - image.image_base())};
}
bool call_bytes(std::span<const std::byte> bytes)
{
    return bytes.size() == slot_size && bytes.front() == std::byte{0xe8};
}
template<class Code, class Slot>
std::optional<OriginalCallJump> inspect_call_jump(const PeImage& image, Rva call,
                                                  std::span<const std::byte> displayed, Code code, Slot slot)
{
    if (!call_bytes(displayed)) return {};
    const auto raw = code(call, displayed.size());
    if (!std::ranges::equal(raw, displayed)) return {};
    ZydisDecoder decoder{};
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32))) return {};
    const auto target = direct_x86(image, decoder, call, raw, ZYDIS_MNEMONIC_CALL);
    if (!target || !slot(*target)) return {};
    const auto jump_size = [&](Rva at) -> std::size_t {
        const auto head = code(at, 1);
        if (head.empty()) return 0;
        return head.front() == std::byte{0xe9} ? slot_size : head.front() == std::byte{0xeb} ? 2 : 0;
    };
    const auto in_call = [&](Rva at) {
        return at.value >= call.value && at.value - call.value < displayed.size();
    };
    const auto size = jump_size(*target);
    // Reject overlap in both directions, including a jump starting before the call.
    if (!size || (target->value < std::uint64_t{call.value} + displayed.size() &&
                  call.value < std::uint64_t{target->value} + size)) return {};
    const auto destination = direct_x86(image, decoder, *target, code(*target, size), ZYDIS_MNEMONIC_JMP);
    if (!destination || in_call(*destination) ||
        (destination->value >= target->value && destination->value - target->value < size) ||
        code(*destination, 1).empty() || jump_size(*destination)) return {};
    return OriginalCallJump{*target, *destination};
}
} // namespace

std::optional<OriginalCallJump> inspect_original_call_jump(const PeImage& image, Rva call,
                                                          std::span<const std::byte> displayed_call)
{
    const auto code = [&](Rva address, std::size_t size) -> std::span<const std::byte> {
        for (const auto& section : image.sections())
            if (section.characteristics & code_flag)
                if (const auto bytes = code_at(image, backed_range(section), section.raw_offset, address, size);
                    !bytes.empty()) return bytes;
        return {};
    };
    return inspect_call_jump(image, call, displayed_call, code, [](Rva) { return true; });
}

std::optional<Rva> IncrementalLinkTableCandidate::destination_at(Rva slot) const noexcept
{
    if (slot.value < slots_.start.value || slot.value >= slots_.end) return {};
    const auto offset = slot.value - slots_.start.value;
    if (offset % slot_size || offset / slot_size >= destinations_.size()) return {};
    return destinations_[offset / slot_size];
}
std::optional<OriginalCallJump> IncrementalLinkTableCandidate::inspect_call(const PeImage& image, Rva call,
                                                                           std::span<const std::byte> displayed) const
{
    if (call.value < code_start_ || image.sha256() != image_sha256_) return {};
    const auto code = [&](Rva rva, std::size_t size) { return code_at(image, section_, raw_offset_, rva, size); };
    const auto jump = inspect_call_jump(image, call, displayed, code, [&](Rva target) { return destination_at(target).has_value(); });
    return jump && destination_at(jump->call_target) == jump->jump_destination ? jump : std::nullopt;
}
std::optional<IncrementalLinkTableCandidate> detect_incremental_link_table(const PeImage& image)
{
    // PeImage accepts only PE32/i386 and rejects overlapping image and file ranges.
    const ImageSection* text = nullptr;
    for (const auto& section : image.sections()) {
        if (section.name != ".text") continue;
        if (text) return {}; // Ambiguous section identity, even if only one is executable.
        text = &section;
    }
    if (!text || !text->raw_size || !(text->characteristics & code_flag)) return {};
    const auto region = backed_range(*text);
    const auto bytes = image.bytes().subspan(text->raw_offset, region.end - region.start.value);
    const auto pad_end = [&](std::size_t start, std::size_t limit) {
        auto at = start;
        while (at < bytes.size() && at - start <= limit && bytes[at] == int3) ++at;
        return at;
    };
    const auto begin = pad_end(0, max_leading_padding);
    if (begin == 0 || begin > max_leading_padding) return {};
    ZydisDecoder decoder{};
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32))) return {};
    IncrementalLinkTableCandidate out;
    const auto rva = [&](std::size_t offset) { return Rva{static_cast<std::uint32_t>(text->rva + offset)}; };
    auto end = begin;
    while (end < bytes.size() && bytes[end] == std::byte{0xe9}) {
        if (out.destinations_.size() == max_slots || bytes.size() - end < slot_size) return {};
        const auto destination = direct_x86(image, decoder, rva(end), bytes.subspan(end, slot_size), ZYDIS_MNEMONIC_JMP);
        if (!destination) return {};
        out.destinations_.push_back(*destination);
        end += slot_size;
    }
    if (out.slot_count() < min_slots) return {};
    const auto after_padding = pad_end(end, max_trailing_padding);
    if (after_padding == end || after_padding - end > max_trailing_padding || after_padding == bytes.size()) return {};
    // Do not accept two runs separated by padding as a truncated first table.
    if (bytes[after_padding] == std::byte{0xe9}) return {};
    auto distinct = out.destinations_;
    std::ranges::sort(distinct, {}, &Rva::value);
    const auto duplicates = std::ranges::unique(distinct);
    distinct.erase(duplicates.begin(), duplicates.end());
    if (distinct.size() < min_destinations) return {};
    for (const auto destination : distinct) {
        // An entry in the same table, its separator, or a different section is not evidence.
        if (destination.value < rva(after_padding).value || destination.value >= region.end) return {};
        const auto offset = destination.value - text->rva;
        ZydisDecodedInstruction instruction{};
        if (bytes[offset] == int3 ||
            !ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&decoder, nullptr, bytes.data() + offset,
                std::min<std::size_t>(ZYDIS_MAX_INSTRUCTION_LENGTH, bytes.size() - offset), &instruction))) return {};
    }
    out.section_ = region;
    out.slots_ = {rva(begin), rva(end).value};
    out.raw_offset_ = text->raw_offset;
    out.code_start_ = rva(after_padding).value;
    out.image_sha256_ = image.sha256();
    out.distinct_destinations_ = distinct.size();
    return out;
}
} // namespace diffzilla::diff
