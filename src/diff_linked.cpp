#include "diff_shared_input_limit.hpp"
#include "diffzilla/diff_linked.hpp"
#include "input_read.hpp"
#include "input_path.hpp"
#include "diff_pe_rules.hpp"
#include <algorithm>
#include <array>
#include <fstream>
#include <iomanip>
#include <map>
#include <sstream>
#include <numeric>
#include <set>
namespace diffzilla::diff
{
namespace
{
void need(bool value, const char* text)
{
    if (!value)
        throw ValidationError(std::string("Linked comparison: ") + text);
}
void limit(bool value, const char* text)
{
    if (!value)
        throw ExportLimitError(std::string("Linked comparison: ") + text);
}
void validate(const LinkedLimits& limits)
{
    need(limits.input_bytes && limits.retained_bytes && limits.metadata_bytes && limits.sections &&
             limits.sections <= 65535 && limits.mask_work && limits.mask_work <= 4000000,
         "invalid resource limits");
}
struct Region {
    std::uint64_t begin = 0, end = 0;
    std::optional<std::uint64_t> file;
    std::optional<std::size_t> section;
};
std::vector<Region> regions(const PeImage& image)
{
    std::vector<Region> out{{0, image.header_size(), 0, {}}};
    for (std::size_t index = 0; index < image.sections().size(); ++index) {
        const auto& section = image.sections()[index];
        if (section.raw_size)
            out.push_back({section.rva, std::uint64_t{section.rva} + section.raw_size, section.raw_offset, index});
        if (section.virtual_size > section.raw_size)
            out.push_back({std::uint64_t{section.rva} + section.raw_size,
                           std::uint64_t{section.rva} + section.virtual_size,
                           {},
                           index});
    }
    std::ranges::sort(out, {}, &Region::begin);
    return out;
}
std::vector<MaskSpan> unite(std::vector<MaskSpan> spans)
{
    std::ranges::sort(spans, {}, &MaskSpan::offset);
    std::vector<MaskSpan> out;
    for (const auto& span : spans) {
        if (!out.empty() && span.offset <= out.back().offset + out.back().size)
            out.back().size =
                std::max(out.back().offset + out.back().size, span.offset + span.size) - out.back().offset;
        else
            out.push_back(span);
    }
    return out;
}
LinkedMaskCoverage resolve(const PeImage& image, const std::vector<Region>& storage, std::string_view original,
                           DiffMaskSide side, const LinkedOptions& options, std::size_t& work,
                           const NativeTaskControl* control)
{
    LinkedMaskCoverage out;
    std::array<std::vector<MaskSpan>, 6> kinds;
    const bool enabled = options.masks_enabled.value_or(options.mask_policy.enabled);
    for (const auto& mask : options.masks) {
        detail::task_checkpoint(control);
        limit(++work <= options.limits.mask_work, "mask work limit exceeded");
        MaskFinding finding{mask.id};
        const auto apply = [&](std::uint64_t offset, std::uint64_t size) {
            if (!size)
                return;
            out.file_spans.push_back({offset, size});
            kinds[static_cast<std::size_t>(mask.kind)].push_back({offset, size});
            finding.applied_bytes += size;
        };
        const auto state = [&]() -> MaskResolutionState {
            if (!enabled)
                return MaskResolutionState::Disabled;
            if (mask.image_sha256 != original)
                return MaskResolutionState::OtherImage;
            if (mask.side != DiffMaskSide::Both && mask.side != side)
                return MaskResolutionState::OtherSide;
            std::uint64_t rva_start = mask.offset;
            if (mask.location == DiffMaskLocation::Symbol && options.symbol_masks &&
                options.symbol_masks->decision(mask.id)) {
                if (mask.kind == DiffMaskKind::PostLinkPatch)
                    return MaskResolutionState::MissingPatch;
                const auto* location = options.symbol_masks->location(mask.id, side);
                if (!location)
                    return MaskResolutionState::MissingAnchor;
                if (location->state != MaskResolutionState::Applied)
                    return location->state;
                need(location->rva.has_value(), "recorded symbol location has no RVA");
                finding.anchor_extent_known = location->extent.has_value();
                if (location->extent && mask.offset + mask.size > *location->extent)
                    return MaskResolutionState::OutsideAnchor;
                if (mask.offset > UINT64_MAX - *location->rva || mask.size > UINT64_MAX - mask.offset - *location->rva)
                    return MaskResolutionState::AddressOverflow;
                rva_start = *location->rva + mask.offset;
            } else {
                if (!mask.unit.empty())
                    return MaskResolutionState::OtherUnit;
                if (mask.kind == DiffMaskKind::PostLinkPatch)
                    return MaskResolutionState::MissingPatch;
                if (mask.location == DiffMaskLocation::Symbol)
                    return MaskResolutionState::MissingAnchor;
            }
            if (mask.location == DiffMaskLocation::File) {
                if (mask.offset >= image.bytes().size())
                    return MaskResolutionState::OutsideScope;
                apply(mask.offset, std::min(mask.size, image.bytes().size() - mask.offset));
            } else {
                bool reserved = false;
                for (const auto& region : storage) {
                    detail::task_checkpoint(control);
                    limit(++work <= options.limits.mask_work, "mask work limit exceeded");
                    const auto begin = std::max(rva_start, region.begin);
                    const auto end = std::min(rva_start + mask.size, region.end);
                    if (begin >= end)
                        continue;
                    if (region.file)
                        apply(*region.file + begin - region.begin, end - begin);
                    else
                        reserved = true;
                }
                if (!finding.applied_bytes)
                    return reserved ? MaskResolutionState::MissingBacking : MaskResolutionState::OutsideScope;
            }
            finding.clipped = finding.applied_bytes != mask.size;
            return MaskResolutionState::Applied;
        };
        finding.state = state();
        out.findings.push_back(std::move(finding));
    }
    for (std::size_t kind = 0; kind < kinds.size(); ++kind)
        for (const auto& span : unite(std::move(kinds[kind])))
            out.bytes_by_kind[kind] += span.size;
    out.file_spans = unite(std::move(out.file_spans));
    for (const auto& span : out.file_spans)
        out.masked_bytes += span.size;
    return out;
}
struct Counter {
    LinkedMeasure value;
    std::size_t row_limit = 0;
    std::uint64_t last_end = 0;
    LinkedChange last_change = LinkedChange::Bytes;
    bool retained = false;
    void difference(std::uint64_t offset, std::uint64_t size, LinkedChange change)
    {
        if (!value.first_difference)
            value.first_difference = offset;
        if (value.difference_ranges && offset == last_end && change == last_change) {
            if (retained)
                value.ranges.back().size += size;
        } else {
            ++value.difference_ranges;
            retained = value.ranges.size() < row_limit;
            if (retained)
                value.ranges.push_back({offset, size, change});
        }
        last_end = offset + size;
        last_change = change;
    }
    void byte(std::uint64_t offset, std::optional<std::byte> left, std::optional<std::byte> right,
              bool excluded = false)
    {
        ++value.total_bytes;
        if (excluded) {
            ++value.excluded_bytes;
            return;
        }
        ++value.compared_bytes;
        if (!left) {
            ++value.base_only_bytes;
            difference(offset, 1, LinkedChange::BaseOnly);
        } else if (!right) {
            ++value.target_only_bytes;
            difference(offset, 1, LinkedChange::TargetOnly);
        } else if (*left != *right) {
            ++value.different_bytes;
            difference(offset, 1, LinkedChange::Bytes);
        } else
            ++value.equal_bytes;
    }
    LinkedMeasure finish()
    {
        if (value.compared_bytes) {
            value.percent = 100.0 * static_cast<double>(value.equal_bytes) / static_cast<double>(value.compared_bytes);
            value.identical =
                !value.different_bytes && !value.target_only_bytes && !value.base_only_bytes && value.geometry_equal;
        }
        return std::move(value);
    }
};
bool masked(std::uint64_t offset, std::span<const MaskSpan> spans, std::size_t& at)
{
    while (at < spans.size() && spans[at].offset + spans[at].size <= offset)
        ++at;
    return at < spans.size() && spans[at].offset <= offset;
}
LinkedMeasure file_compare(const PeImage& left, const PeImage& right, std::span<const MaskSpan> lm,
                           std::span<const MaskSpan> rm, std::size_t rows, const NativeTaskControl* control)
{
    Counter out;
    out.row_limit = rows;
    std::size_t li = 0, ri = 0;
    const auto size = std::max(left.bytes().size(), right.bytes().size());
    for (std::size_t n = 0; n < size; ++n) {
        if (!(n & 65535))
            detail::task_progress(control, "linked-file-bytes", n, size);
        const auto a = n < left.bytes().size() ? std::optional(left.bytes()[n]) : std::nullopt;
        const auto b = n < right.bytes().size() ? std::optional(right.bytes()[n]) : std::nullopt;
        const bool excluded = (a && masked(n, lm, li)) || (b && masked(n, rm, ri));
        out.byte(n, a, b, excluded);
    }
    detail::task_checkpoint(control);
    return out.finish();
}
LinkedMeasure image_compare(const PeImage& left, const PeImage& right, const std::vector<Region>& a,
                            const std::vector<Region>& b, std::size_t rows, std::vector<LinkedSectionLayout>& layouts,
                            const NativeTaskControl* control)
{
    Counter out;
    // The same sweep feeds section-local counters, avoiding per-section rescans
    // or allocation proportional to SizeOfImage. Detail ranges stay global.
    std::vector<Counter> target_sections(left.sections().size()), base_sections(right.sections().size());
    out.row_limit = rows;
    out.value.geometry_equal = left.image_size() == right.image_size();
    std::vector<std::uint64_t> cuts{0, left.image_size(), right.image_size()};
    for (const auto* spans : {&a, &b})
        for (const auto& r : *spans) {
            cuts.push_back(r.begin);
            cuts.push_back(r.end);
        }
    std::ranges::sort(cuts);
    cuts.erase(std::unique(cuts.begin(), cuts.end()), cuts.end());
    std::size_t ai = 0, bi = 0;
    const auto selected = [](const auto& spans, std::size_t& at, std::uint64_t begin) -> const Region* {
        while (at < spans.size() && spans[at].end <= begin)
            ++at;
        return at < spans.size() && spans[at].begin <= begin ? &spans[at] : nullptr;
    };
    for (std::size_t n = 1; n < cuts.size(); ++n) {
        const auto begin = cuts[n - 1], size = cuts[n] - begin;
        detail::task_progress(control, "linked-rva-ranges", n, cuts.size());
        const auto* x = selected(a, ai, begin);
        const auto* y = selected(b, bi, begin);
        auto* target = x && x->section ? &target_sections[*x->section] : nullptr;
        auto* base = y && y->section ? &base_sections[*y->section] : nullptr;
        const bool xf = x && x->file, yf = y && y->file;
        const int xkind = xf ? 2 : x ? 1 : begin < left.image_size() ? 0 : -1;
        const int ykind = yf ? 2 : y ? 1 : begin < right.image_size() ? 0 : -1;
        for (auto* counter : {&out, target, base}) {
            if (!counter)
                continue;
            if (xkind != ykind) {
                counter->value.geometry_equal = false;
                counter->value.layout_different_bytes += size;
                if (!xf && !yf)
                    counter->difference(begin, size, LinkedChange::Layout);
            }
            if (x && y && !xf && !yf)
                counter->value.reserved_equal_bytes += size;
        }
        if (!xf && !yf)
            continue;
        for (std::uint64_t k = 0; k < size; ++k) {
            if (!(k & 65535))
                detail::task_checkpoint(control);
            const auto av = xf ? std::optional(left.bytes()[static_cast<std::size_t>(*x->file + begin - x->begin + k)])
                               : std::nullopt;
            const auto bv = yf ? std::optional(right.bytes()[static_cast<std::size_t>(*y->file + begin - y->begin + k)])
                               : std::nullopt;
            out.byte(begin + k, av, bv);
            if (target)
                target->byte(begin + k, av, bv);
            if (base)
                base->byte(begin + k, av, bv);
        }
    }
    layouts.reserve(std::min(rows, target_sections.size() + base_sections.size()));
    for (std::size_t index = 0; index < std::max(target_sections.size(), base_sections.size()); ++index) {
        detail::task_checkpoint(control);
        if (index < target_sections.size() && layouts.size() < rows)
            layouts.push_back({DiffMaskSide::Target, index, left.sections()[index], target_sections[index].finish()});
        if (index < base_sections.size() && layouts.size() < rows)
            layouts.push_back({DiffMaskSide::Base, index, right.sections()[index], base_sections[index].finish()});
    }
    return out.finish();
}
std::uint64_t integer(std::span<const std::byte> bytes, std::uint64_t offset, std::size_t width)
{
    need(width && width <= 8 && offset <= bytes.size() && width <= bytes.size() - offset,
         "header field exceeds recorded input");
    std::uint64_t value = 0;
    for (std::size_t n = 0; n < width; ++n)
        value |= std::uint64_t(std::to_integer<unsigned>(bytes[static_cast<std::size_t>(offset + n)])) << (8 * n);
    return value;
}
// Reads each field at its fixed offset, so it also works on a file the image reader refuses.
void headers(LinkedImageReport& out, std::span<const std::byte> a, std::span<const std::byte> b, std::size_t a_sections,
             std::size_t b_sections, const NativeTaskControl* control)
{
    const auto field = [&](std::string name, std::size_t width, std::optional<std::uint64_t> x,
                           std::optional<std::uint64_t> y) {
        detail::task_checkpoint(control);
        ++out.header_fields;
        const auto av = x ? std::optional(integer(a, *x, width)) : std::nullopt;
        const auto bv = y ? std::optional(integer(b, *y, width)) : std::nullopt;
        if (av != bv) {
            ++out.header_differences;
            if (out.headers.size() < out.row_limit)
                out.headers.push_back({std::move(name), width, av, bv, x, y});
        }
    };
    constexpr const char* dos[]{"Magic",
                                "BytesOnLastPage",
                                "Pages",
                                "Relocations",
                                "HeaderParagraphs",
                                "MinExtraParagraphs",
                                "MaxExtraParagraphs",
                                "InitialSS",
                                "InitialSP",
                                "Checksum",
                                "InitialIP",
                                "InitialCS",
                                "RelocationTableOffset",
                                "OverlayNumber"};
    for (std::size_t n = 0; n < std::size(dos); ++n)
        field(std::string("DOS.") + dos[n], 2, n * 2, n * 2);
    for (std::size_t n = 0; n < 4; ++n)
        field("DOS.Reserved[" + std::to_string(n) + "]", 2, 28 + n * 2, 28 + n * 2);
    field("DOS.OEMIdentifier", 2, 36, 36);
    field("DOS.OEMInformation", 2, 38, 38);
    for (std::size_t n = 0; n < 10; ++n)
        field("DOS.Reserved2[" + std::to_string(n) + "]", 2, 40 + n * 2, 40 + n * 2);
    field("DOS.PEHeaderOffset", 4, 60, 60);
    const auto ap = integer(a, 60, 4), bp = integer(b, 60, 4);
    field("PE.Signature", 4, ap, bp);
    struct Spec {
        const char* name;
        std::size_t offset, width;
    };
    constexpr Spec coff[]{{"Machine", 4, 2},          {"NumberOfSections", 6, 2},
                          {"TimeDateStamp", 8, 4},    {"PointerToSymbolTable", 12, 4},
                          {"NumberOfSymbols", 16, 4}, {"SizeOfOptionalHeader", 20, 2},
                          {"Characteristics", 22, 2}};
    for (const auto& s : coff)
        field(std::string("COFF.") + s.name, s.width, ap + s.offset, bp + s.offset);
    constexpr Spec optional[]{{"Magic", 0, 2},
                              {"MajorLinkerVersion", 2, 1},
                              {"MinorLinkerVersion", 3, 1},
                              {"SizeOfCode", 4, 4},
                              {"SizeOfInitializedData", 8, 4},
                              {"SizeOfUninitializedData", 12, 4},
                              {"AddressOfEntryPoint", 16, 4},
                              {"BaseOfCode", 20, 4},
                              {"BaseOfData", 24, 4},
                              {"ImageBase", 28, 4},
                              {"SectionAlignment", 32, 4},
                              {"FileAlignment", 36, 4},
                              {"MajorOperatingSystemVersion", 40, 2},
                              {"MinorOperatingSystemVersion", 42, 2},
                              {"MajorImageVersion", 44, 2},
                              {"MinorImageVersion", 46, 2},
                              {"MajorSubsystemVersion", 48, 2},
                              {"MinorSubsystemVersion", 50, 2},
                              {"Win32VersionValue", 52, 4},
                              {"SizeOfImage", 56, 4},
                              {"SizeOfHeaders", 60, 4},
                              {"CheckSum", 64, 4},
                              {"Subsystem", 68, 2},
                              {"DllCharacteristics", 70, 2},
                              {"SizeOfStackReserve", 72, 4},
                              {"SizeOfStackCommit", 76, 4},
                              {"SizeOfHeapReserve", 80, 4},
                              {"SizeOfHeapCommit", 84, 4},
                              {"LoaderFlags", 88, 4},
                              {"NumberOfRvaAndSizes", 92, 4}};
    for (const auto& s : optional)
        field(std::string("Optional.") + s.name, s.width, ap + 24 + s.offset, bp + 24 + s.offset);
    const auto ad = integer(a, ap + 24 + 92, 4), bd = integer(b, bp + 24 + 92, 4);
    constexpr const char* directories[]{
        "Export",    "Import", "Resource",   "Exception",   "Security", "BaseRelocation", "Debug", "Architecture",
        "GlobalPtr", "TLS",    "LoadConfig", "BoundImport", "IAT",      "DelayImport",    "CLR",   "Reserved"};
    for (std::size_t n = 0; n < std::max(ad, bd); ++n) {
        const auto name = n < std::size(directories) ? std::string(directories[n]) : std::to_string(n);
        const auto x = n < ad ? std::optional(ap + 24 + 96 + n * 8) : std::nullopt;
        const auto y = n < bd ? std::optional(bp + 24 + 96 + n * 8) : std::nullopt;
        field("Directory." + name + (n == 4 ? ".FileOffset" : ".RVA"), 4, x, y);
        field("Directory." + name + ".Size", 4, x ? std::optional(*x + 4) : std::nullopt,
              y ? std::optional(*y + 4) : std::nullopt);
    }
    const auto as = ap + 24 + integer(a, ap + 20, 2), bs = bp + 24 + integer(b, bp + 20, 2);
    constexpr Spec section[]{{"NameBits", 0, 8},
                             {"VirtualSize", 8, 4},
                             {"RVA", 12, 4},
                             {"SizeOfRawData", 16, 4},
                             {"PointerToRawData", 20, 4},
                             {"PointerToRelocations", 24, 4},
                             {"PointerToLinenumbers", 28, 4},
                             {"NumberOfRelocations", 32, 2},
                             {"NumberOfLinenumbers", 34, 2},
                             {"Characteristics", 36, 4}};
    for (std::size_t n = 0; n < std::max(a_sections, b_sections); ++n)
        for (const auto& s : section)
            field("Section[" + std::to_string(n) + "]." + s.name, s.width,
                  n < a_sections ? std::optional(as + n * 40 + s.offset) : std::nullopt,
                  n < b_sections ? std::optional(bs + n * 40 + s.offset) : std::nullopt);
}
// Structured PE records, decoded per side and paired by field name.
struct RecordField {
    std::string name;
    std::size_t width = 0;
    std::uint64_t value = 0;
    std::optional<std::uint64_t> offset;
    LinkedHeaderRecord record;
};
struct RecordFailure {
    const char* suffix;
};
constexpr std::size_t record_field_limit = 16384;
class RecordReader
{
    const PeImage& image_;
    const NativeTaskControl* control_;
    std::span<const std::byte> bytes_;
    std::vector<RecordField> out_, kind_;
    LinkedHeaderRecord record_ = LinkedHeaderRecord::Other;

  public:
    RecordReader(const PeImage& image, const NativeTaskControl* control)
        : image_(image), control_(control), bytes_(image.bytes())
    {
    }
    std::uint64_t value(std::uint64_t at, std::size_t width) const
    {
        if (at > bytes_.size() || width > bytes_.size() - at)
            throw RecordFailure{"Malformed"};
        std::uint64_t out = 0;
        for (std::size_t n = 0; n < width; ++n)
            out |= std::uint64_t(std::to_integer<unsigned>(bytes_[static_cast<std::size_t>(at + n)])) << (8 * n);
        return out;
    }
    std::uint64_t file(std::uint64_t rva, std::uint64_t size) const
    {
        if (rva > UINT32_MAX)
            throw RecordFailure{"Malformed"};
        const auto at = image_.file_offset(Rva{static_cast<std::uint32_t>(rva)}, size);
        if (!at)
            throw RecordFailure{"Malformed"};
        return *at;
    }
    void computed(std::string name, std::size_t width, std::uint64_t v, std::optional<std::uint64_t> at)
    {
        detail::task_checkpoint(control_);
        if (out_.size() + kind_.size() >= record_field_limit)
            throw RecordFailure{"Limited"};
        kind_.push_back({std::move(name), width, v, at, record_});
    }
    void raw(std::string name, std::size_t width, std::uint64_t at)
    {
        computed(std::move(name), width, value(at, width), at);
    }
    // A record kind is all or nothing: a malformed or oversized kind is
    // reported by one marker field instead of partial rows.
    template <class F> void kind(const char* name, F&& read, LinkedHeaderRecord record = LinkedHeaderRecord::Other)
    {
        kind_.clear();
        record_ = record;
        try {
            read();
        } catch (const RecordFailure& failure) {
            kind_.clear();
            kind_.push_back({std::string(name) + "." + failure.suffix, 1, 1, std::nullopt, record_});
        }
        out_.insert(out_.end(), std::make_move_iterator(kind_.begin()), std::make_move_iterator(kind_.end()));
        kind_.clear();
    }
    std::vector<RecordField> take() { return std::move(out_); }
};
std::string record_hex(std::uint64_t value, int digits)
{
    std::ostringstream text;
    text << "0x" << std::uppercase << std::hex << std::setw(digits) << std::setfill('0') << value;
    return text.str();
}
std::vector<RecordField> pe_records(const PeImage& image, const NativeTaskControl* control)
{
    RecordReader r(image, control);
    const auto pe = r.value(60, 4);
    // Rich: one DanS/XOR block within the DOS stub.
    std::optional<std::uint64_t> rich;
    r.kind("Rich", [&] {
        std::optional<std::pair<std::uint64_t, std::uint64_t>> found;
        bool marker = false;
        for (std::uint64_t end = 64; end + 8 <= pe; end += 4) {
            if (r.value(end, 4) != 0x68636952)
                continue;
            marker = true;
            const auto key = r.value(end + 4, 4);
            for (std::uint64_t begin = 64; begin + 16 <= end; begin += 4) {
                detail::task_checkpoint(control);
                if ((end - begin - 16) % 8 || (r.value(begin, 4) ^ key) != 0x536e6144 ||
                    r.value(begin + 4, 4) != key || r.value(begin + 8, 4) != key || r.value(begin + 12, 4) != key)
                    continue;
                if (found)
                    throw RecordFailure{"Malformed"};
                found = std::pair{begin, end};
            }
        }
        if (marker && !found)
            throw RecordFailure{"Malformed"};
        if (!found)
            return;
        const auto [begin, end] = *found;
        const auto key = r.value(end + 4, 4);
        r.computed("Rich.Offset", 4, begin, begin);
        r.raw("Rich.Key", 4, end + 4);
        r.computed("Rich.Entries", 4, (end - begin - 16) / 8, begin + 16);
        for (std::uint64_t at = begin + 16, n = 0; at < end; at += 8, ++n) {
            const auto id = r.value(at, 4) ^ key, count = r.value(at + 4, 4) ^ key;
            const auto entry = "Rich[" + std::to_string(n) + "].";
            r.computed(entry + "ProductId", 2, id >> 16, at);
            r.computed(entry + "Build", 2, id & 0xffff, at);
            r.computed(entry + "Count", 4, count, at + 4);
        }
        rich = begin;
    });
    // The real-mode stub: the bytes after the DOS header, up to the Rich block or PE header.
    r.kind("DOS.Stub", [&] {
        if (pe < 64)
            throw RecordFailure{"Malformed"};
        const auto end = rich.value_or(pe);
        r.computed("DOS.Stub.Size", 4, end - 64, 64);
        for (std::uint64_t at = 64; at < end; at += 8)
            r.raw("DOS.Stub[+" + record_hex(at - 64, 4) + "]",
                  static_cast<std::size_t>(std::min<std::uint64_t>(8, end - at)), at);
    });
    r.kind("Debug", [&] {
        const auto d = image.directory(static_cast<ImageDirectory>(6));
        if (!d.size)
            return;
        if (d.size % 28)
            throw RecordFailure{"Malformed"};
        const auto at = r.file(d.rva, d.size);
        r.computed("Debug.Entries", 4, d.size / 28, at);
        for (std::uint64_t n = 0; n < d.size / 28; ++n) {
            const auto e = at + n * 28;
            const auto entry = "Debug[" + std::to_string(n) + "].";
            r.raw(entry + "Characteristics", 4, e);
            r.raw(entry + "TimeDateStamp", 4, e + 4);
            r.raw(entry + "MajorVersion", 2, e + 8);
            r.raw(entry + "MinorVersion", 2, e + 10);
            r.raw(entry + "Type", 4, e + 12);
            r.raw(entry + "SizeOfData", 4, e + 16);
            r.raw(entry + "AddressOfRawData", 4, e + 20);
            r.raw(entry + "PointerToRawData", 4, e + 24);
            const auto type = r.value(e + 12, 4), size = r.value(e + 16, 4), rva = r.value(e + 20, 4),
                       pointer = r.value(e + 24, 4);
            if (type != 2 || size < 4)
                continue;
            // CodeView: the PDB identity and path the linker wrote.
            const auto p = pointer ? pointer : r.file(rva, size);
            if (p > image.bytes().size() || size > image.bytes().size() - p)
                throw RecordFailure{"Malformed"};
            const auto format = r.value(p, 4);
            r.raw(entry + "CodeView.Format", 4, p);
            std::uint64_t path = 0;
            if (format == 0x53445352 && size >= 24) { // RSDS
                r.raw(entry + "CodeView.Guid[0]", 8, p + 4);
                r.raw(entry + "CodeView.Guid[1]", 8, p + 12);
                r.raw(entry + "CodeView.Age", 4, p + 20);
                path = 24;
            } else if (format == 0x3031424e && size >= 16) { // NB10
                r.raw(entry + "CodeView.Offset", 4, p + 4);
                r.raw(entry + "CodeView.Signature", 4, p + 8);
                r.raw(entry + "CodeView.Age", 4, p + 12);
                path = 16;
            }
            if (path) {
                std::uint64_t length = 0;
                while (path + length < size && r.value(p + path + length, 1)) {
                    detail::task_checkpoint(control);
                    ++length;
                }
                r.computed(entry + "CodeView.PathBytes", 4, length, p + path);
            }
        }
    });
    r.kind("Relocation", [&] {
        const auto d = image.directory(ImageDirectory::BaseRelocation);
        if (!d.size)
            return;
        const auto at = r.file(d.rva, d.size);
        std::uint64_t blocks = 0, fixups = 0;
        std::map<std::uint64_t, std::size_t> seen;
        for (std::uint64_t offset = 0; offset < d.size;) {
            if (d.size - offset < 8)
                throw RecordFailure{"Malformed"};
            const auto page = r.value(at + offset, 4), size = r.value(at + offset + 4, 4);
            if (size < 8 || size % 2 || size > d.size - offset)
                throw RecordFailure{"Malformed"};
            // Blocks pair by page, not position, so one inserted page does not shift the rest.
            auto name = "Relocation[page " + record_hex(page, 8);
            if (const auto copy = seen[page]++)
                name += " #" + std::to_string(copy + 1);
            name += "].";
            std::uint64_t count = 0, hash = 14695981039346656037ull;
            for (std::uint64_t e = 8; e < size; e += 2) {
                const auto v = r.value(at + offset + e, 2);
                count += (v >> 12) != 0; // Type 0 is alignment padding.
                hash = (hash ^ v) * 1099511628211ull;
            }
            r.raw(name + "BlockSize", 4, at + offset + 4);
            r.computed(name + "Fixups", 4, count, at + offset + 8);
            r.computed(name + "EntryHash", 8, hash, at + offset + 8);
            ++blocks;
            fixups += count;
            offset += size;
        }
        r.computed("Relocation.Blocks", 4, blocks, at);
        r.computed("Relocation.Fixups", 4, fixups, at);
    }, LinkedHeaderRecord::Relocation);
    r.kind("Overlay", [&] {
        std::uint64_t end = image.header_size();
        for (const auto& s : image.sections())
            if (s.raw_size)
                end = std::max(end, std::uint64_t{s.raw_offset} + s.raw_size);
        const auto size = image.bytes().size() > end ? image.bytes().size() - end : 0;
        const auto at = size ? std::optional(end) : std::nullopt;
        r.computed("Overlay.Offset", 4, size ? end : 0, at);
        r.computed("Overlay.Size", 4, size, at);
    }, LinkedHeaderRecord::Overlay);
    return r.take();
}
void records(LinkedImageReport& out, const PeImage& a, const PeImage& b, const NativeTaskControl* control)
{
    const auto left = pe_records(a, control), right = pe_records(b, control);
    std::map<std::string_view, std::size_t> index;
    for (std::size_t n = 0; n < right.size(); ++n)
        index.emplace(right[n].name, n);
    std::vector<bool> paired(right.size());
    const auto compare = [&](const RecordField* x, const RecordField* y) {
        detail::task_checkpoint(control);
        ++out.record_fields;
        const auto av = x ? std::optional(x->value) : std::nullopt;
        const auto bv = y ? std::optional(y->value) : std::nullopt;
        if (x && y && av == bv && x->width == y->width)
            return;
        ++out.record_differences;
        if (out.records.size() < out.row_limit)
            out.records.push_back({(x ? x : y)->name, std::max(x ? x->width : 0, y ? y->width : 0), av, bv,
                                   x ? x->offset : std::nullopt, y ? y->offset : std::nullopt, (x ? x : y)->record});
    };
    for (const auto& x : left) {
        const auto found = index.find(x.name);
        const RecordField* y = nullptr;
        if (found != index.end() && !paired[found->second]) {
            paired[found->second] = true;
            y = &right[found->second];
        }
        compare(&x, y);
    }
    for (std::size_t n = 0; n < right.size(); ++n)
        if (!paired[n])
            compare(nullptr, &right[n]);
}
} // namespace
std::string escaped_section_name(std::string_view name)
{
    need(name.size() <= 8, "section name exceeds eight bytes");
    constexpr char digits[] = "0123456789ABCDEF";
    std::string out;
    for (const unsigned char c : name) {
        if (c >= 0x20 && c <= 0x7e && c != '\\')
            out += static_cast<char>(c);
        else {
            out += "\\x";
            out += digits[c >> 4];
            out += digits[c & 15];
        }
    }
    return out;
}
void validate_linked_limits(const LinkedLimits& limits) { validate(limits); }
std::string_view linked_change_name(LinkedChange change) noexcept
{
    switch (change) {
    case LinkedChange::Bytes:
        return "bytes";
    case LinkedChange::TargetOnly:
        return "target-only";
    case LinkedChange::BaseOnly:
        return "base-only";
    case LinkedChange::Layout:
        return "layout";
    }
    return {};
}
LinkedImageReport compare_linked_images(const PeImage& public_target, const PeImage& public_base,
                                        const LinkedOptions& public_options, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    validate(public_options.limits);
    for (const auto* image : {&public_target, &public_base})
        need(image->header_size() && image->header_size() <= image->bytes().size(),
             "The input has no PE header bytes");
    const auto& bounds = public_options.limits;
    need(public_options.row_limit <= 8192 && public_options.masks.size() <= 65536,
         "presentation or mask record limit exceeded");
    limit(public_target.bytes().size() <= bounds.input_bytes && public_base.bytes().size() <= bounds.input_bytes,
          "input-byte limit exceeded");
    limit(public_target.sections().size() <= bounds.sections && public_base.sections().size() <= bounds.sections,
          "section limit exceeded");
    const auto count = public_target.sections().size() + public_base.sections().size() + 2;
    std::uint64_t metadata =
        131072 + count * 1536 + public_options.row_limit * 2048 + public_options.masks.size() * 2048;
    metadata += std::min<std::uint64_t>(bounds.mask_work, std::uint64_t{public_options.masks.size()} * count * 2) *
                sizeof(MaskSpan) * 4;
    if (public_options.rules.any())
        metadata += 16ull * 1024 * 1024;
    if (public_options.symbol_masks)
        metadata += 2ull * public_options.symbol_masks->retained_bytes();
    for (const auto& m : public_options.masks) {
        limit(m.id.size() <= 4096 && m.note.size() <= 4096 && m.unit.size() <= 4096 && m.symbol.size() <= 4096 &&
                  m.patch.size() <= 4096 && m.image_sha256.size() <= 64,
              "mask text limit exceeded");
        metadata += 4 * (m.id.size() + m.note.size() + m.unit.size() + m.symbol.size() + m.patch.size() +
                         m.image_sha256.size());
    }
    limit(metadata <= bounds.metadata_bytes, "metadata budget exceeded");
    limit(2ull * (public_target.bytes().size() + public_base.bytes().size()) + 3 * metadata <= bounds.retained_bytes,
          "stored input and output budget exceeded");
    // Ownership precedes every user progress callback.
    const PeImage target = public_target, base = public_base;
    const LinkedOptions options = public_options;
    validate_diff_mask_policy(options.mask_policy);
    validate_diff_mask_rules(options.rules);
    if (options.symbol_masks)
        need(options.symbol_masks->target_sha256() == target.sha256() &&
                 options.symbol_masks->base_sha256() == base.sha256(),
             "symbol mask locations belong to other images");
    std::set<std::string_view> ids;
    for (const auto& m : options.masks) {
        validate_diff_mask(m, options.mask_policy);
        need(ids.insert(m.id).second, "duplicate mask ID");
        if (options.symbol_masks)
            if (const auto* captured = options.symbol_masks->decision(m.id))
                need(*captured == m, "The symbol mask decision changed after locations were read");
    }
    if (options.symbol_masks)
        for (const auto& captured : options.symbol_masks->decisions())
            need(ids.contains(captured.id), "The comparison options omit the saved symbol decision");
    detail::task_progress(control, "linked-inputs-sealed", 0, 3);
    const auto a = regions(target), b = regions(base);
    LinkedImageReport out;
    out.target_sha256 = target.sha256();
    out.base_sha256 = base.sha256();
    out.target_file_size = target.bytes().size();
    out.base_file_size = base.bytes().size();
    out.target_image_size = target.image_size();
    out.base_image_size = base.image_size();
    out.row_limit = options.row_limit;
    out.masks_enabled = options.masks_enabled.value_or(options.mask_policy.enabled);
    if (options.symbol_masks)
        out.symbol_mask_source_identity = options.symbol_masks->source_identity();
    out.configured_mask_policy = options.mask_policy;
    out.configured_rules = options.rules;
    std::size_t work = 0;
    out.target_masks = resolve(target, a, target.sha256(), DiffMaskSide::Target, options, work, control);
    out.base_masks = resolve(base, b, target.sha256(), DiffMaskSide::Base, options, work, control);
    for (const auto& pair : {std::pair{&target, &out.target_masks}, std::pair{&base, &out.base_masks}}) {
        auto& coverage = *pair.second;
        coverage.rules = pe_rules::scan_pe_mask_rules(*pair.first, options, work, control);
        for (const auto& finding : coverage.rules)
            if (finding.state == PeRuleState::Applied)
                coverage.file_spans.insert(coverage.file_spans.end(), finding.file_spans.begin(),
                                           finding.file_spans.end());
        coverage.file_spans = unite(std::move(coverage.file_spans));
        coverage.masked_bytes = 0;
        for (const auto& span : coverage.file_spans)
            coverage.masked_bytes += span.size;
    }
    out.raw_file = file_compare(target, base, {}, {}, options.row_limit, control);
    out.target_section_count = target.sections().size();
    out.base_section_count = base.sections().size();
    out.raw_image = image_compare(target, base, a, b, options.row_limit, out.section_layout, control);
    out.masked_file =
        file_compare(target, base, out.target_masks.file_spans, out.base_masks.file_spans, options.row_limit, control);
    headers(out, target.bytes(), base.bytes(), target.sections().size(), base.sections().size(), control);
    records(out, target, base, control);
    out.decisions = options.masks;
    detail::task_progress(control, "linked-images-complete", 3, 3);
    return out;
}
PeImage load_linked_image(const std::filesystem::path& public_path, const LinkedLimits& bounds,
                          const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    validate(bounds);
    need(!public_path.empty() && public_path.native().size() <= 65536, "input path is empty or oversized");
    const auto path = public_path;
    const auto resolved = detail::ordered_input_path(path, control ? control->stop_token : std::stop_token{});
    std::error_code error;
    need(std::filesystem::is_regular_file(detail::physical_path(resolved), error) && !error,
         "executable input must be a regular file");
    auto bytes = detail::read_whole_input<std::vector<std::byte>>(
        detail::physical_path(resolved),
        {"cannot open executable input", "cannot determine executable size", "could not read the whole executable",
         "executable changed while being read"},
        [](const char* message) { need(false, message); },
        [&](std::uint64_t size) {
            limit(size <= bounds.input_bytes && size * 2 + 8 * 1024 * 1024 <= bounds.retained_bytes,
                  "Reading the executable exceeded the input limit" DIFFZILLA_SHARED_INPUT_LIMIT);
        },
        control);
    auto image = parse_pe(std::move(bytes));
    limit(image.sections().size() <= bounds.sections, "Reading the sections exceeded the limit");
    detail::task_checkpoint(control);
    return image;
}
std::optional<LinkedHeaderComparison> compare_raw_headers(std::span<const std::byte> target, std::span<const std::byte> base,
                                                          std::size_t row_limit)
{
    // The loader takes at most 96 sections; a damaged count names no more rows than that.
    static constexpr std::size_t section_limit = 96;
    const auto sections = [](std::span<const std::byte> bytes) {
        return std::min<std::size_t>(section_limit, integer(bytes, integer(bytes, 60, 4) + 6, 2));
    };
    LinkedImageReport out;
    out.row_limit = row_limit;
    try {
        headers(out, target, base, sections(target), sections(base), nullptr);
    } catch (const ValidationError&) {
        return std::nullopt; // Too short for the headers it names.
    }
    return LinkedHeaderComparison{out.header_fields, out.header_differences, std::move(out.headers)};
}
} // namespace diffzilla::diff
