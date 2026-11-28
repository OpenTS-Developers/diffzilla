#include "diff_pe_rules.hpp"
#include <algorithm>
#include <map>
#include <utility>

namespace diffzilla::diff
{
std::string_view pe_rule_state_name(PeRuleState state) noexcept
{
    switch (state) {
    case PeRuleState::Disabled:
        return "disabled";
    case PeRuleState::NotPresent:
        return "not-present";
    case PeRuleState::Applied:
        return "applied";
    case PeRuleState::Malformed:
        return "malformed";
    case PeRuleState::MissingBacking:
        return "missing-backing";
    case PeRuleState::Conflict:
        return "conflicting-structure";
    case PeRuleState::ConfirmationRequired:
        return "confirmation-required";
    }
    return {};
}
namespace pe_rules
{
namespace
{
struct RuleFailure {
    PeRuleState state;
    const char* text;
};
void require(bool value, const char* text, PeRuleState state = PeRuleState::Malformed)
{
    if (!value)
        throw RuleFailure{state, text};
}
bool overlaps(MaskSpan a, MaskSpan b)
{
    return a.size && b.size && a.offset < b.offset + b.size && b.offset < a.offset + a.size;
}
std::vector<MaskSpan> united(std::vector<MaskSpan> spans)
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
class Scanner
{
    const PeImage& image_;
    const LinkedOptions& options_;
    std::size_t& work_;
    const NativeTaskControl* control_;
    std::span<const std::byte> bytes_;
    std::uint64_t pe_, optional_, table_, mapped_end_;
    std::uint32_t directories_;
    std::size_t retained_ranges_ = 0;
    static constexpr std::size_t record_limit = 16384;

    void step(std::size_t cost = 1)
    {
        diffzilla::detail::task_checkpoint(control_);
        if (work_ > options_.limits.mask_work || cost > options_.limits.mask_work - work_)
            throw ExportLimitError("PE mask rules: work limit exceeded");
        work_ += cost;
    }
    void capacity(std::size_t count)
    {
        if (count > record_limit)
            throw ExportLimitError("PE mask rules exceeded the record limit");
    }
    bool backed(std::uint64_t at, std::uint64_t size) const
    {
        return at <= bytes_.size() && size <= bytes_.size() - at;
    }
    std::uint32_t value(std::uint64_t at, unsigned width = 4) const
    {
        require(backed(at, width), "truncated metadata record", PeRuleState::MissingBacking);
        std::uint32_t out = 0;
        for (unsigned i = 0; i < width; ++i)
            out |= std::to_integer<std::uint32_t>(bytes_[static_cast<std::size_t>(at + i)]) << (8 * i);
        return out;
    }
    std::uint64_t file(std::uint64_t rva, std::uint64_t size)
    {
        step(image_.sections().size() + 1);
        require(rva <= UINT32_MAX && size <= (1ull << 32) - rva, "metadata RVA overflow");
        const auto offset = image_.file_offset(Rva{static_cast<std::uint32_t>(rva)}, size);
        require(offset.has_value(), "metadata has no contiguous initialized backing", PeRuleState::MissingBacking);
        return *offset;
    }
    void add(PeRuleFinding& out, std::uint64_t at, std::uint64_t size)
    {
        if (!size)
            return;
        step();
        require(backed(at, size), "exclusion exceeds file backing", PeRuleState::MissingBacking);
        capacity(++retained_ranges_);
        out.file_spans.push_back({at, size});
    }
    DataDirectory directory(unsigned slot) const
    {
        const auto out = image_.directory(static_cast<ImageDirectory>(slot));
        require((out.rva == 0) == (out.size == 0), "inconsistent directory address and size");
        return out;
    }
    void no_executable_or_header(MaskSpan range)
    {
        require(!overlaps(range, {0, table_}), "metadata aliases DOS/PE/section headers", PeRuleState::Conflict);
        for (const auto& s : image_.sections()) {
            step();
            require(!(s.characteristics & 0x20000000u) || !overlaps(range, {s.raw_offset, s.raw_size}),
                    "metadata aliases executable section bytes", PeRuleState::Conflict);
        }
    }
    void no_directory(MaskSpan candidate, unsigned except = UINT32_MAX)
    {
        // Only declared root spans are classified here. This does not prove
        // unreferenced storage or discover secondary import/resource payloads.
        for (unsigned i = 0; i < directories_; ++i) {
            step();
            if (i == except)
                continue;
            // The global-pointer directory explicitly has Size == 0.
            const auto d = image_.directory(static_cast<ImageDirectory>(i));
            if (i == 8 && !d.size)
                continue;
            require((d.rva == 0) == (d.size == 0), "inconsistent directory address and size");
            if (!d.size)
                continue;
            const auto at = i == 4 ? d.rva : file(d.rva, d.size);
            require(backed(at, d.size), "directory is outside the file", PeRuleState::MissingBacking);
            require(!overlaps(candidate, {at, d.size}), "exclusion aliases another directory", PeRuleState::Conflict);
        }
    }
    void resources(PeRuleFinding& out, std::vector<MaskSpan>* protected_storage = nullptr)
    {
        const auto d = directory(2);
        if (!d.size)
            return;
        const auto relative = [&](std::uint64_t offset, std::uint64_t size) {
            require(offset <= d.size && size <= d.size - offset, "resource record exceeds its directory");
            return file(std::uint64_t{d.rva} + offset, size);
        };
        struct Block {
            std::uint64_t end;
            unsigned kind;
        };
        std::map<std::uint64_t, Block> blocks;
        const auto block = [&](std::uint64_t offset, std::uint64_t size, unsigned kind) {
            const auto at = relative(offset, size);
            no_directory({at, size}, 2);
            auto next = blocks.lower_bound(at);
            if (next != blocks.end() && next->first == at && next->second.end == at + size && next->second.kind == kind)
                return at;
            require(next == blocks.end() || at + size <= next->first, "overlapping resource records",
                    PeRuleState::Conflict);
            require(next == blocks.begin() || std::prev(next)->second.end <= at, "overlapping resource records",
                    PeRuleState::Conflict);
            capacity(blocks.size() + 1);
            blocks.emplace_hint(next, at, Block{at + size, kind});
            return at;
        };
        struct Frame {
            std::uint32_t offset;
            std::uint64_t at;
            unsigned count, named, index = 0;
        };
        std::vector<Frame> stack;
        std::map<std::uint32_t, unsigned> colors;
        std::vector<MaskSpan> payloads;
        const auto enter = [&](std::uint32_t offset) {
            step();
            require(!(offset & 3), "unaligned resource directory");
            if (stack.size() >= 64)
                throw ExportLimitError("PE mask rules: resource depth limit exceeded");
            const auto at = relative(offset, 16);
            const auto named = value(at + 12, 2), count = named + value(at + 14, 2);
            block(offset, 16ull + 8ull * count, 0);
            no_executable_or_header({at, 16ull + 8ull * count});
            capacity(colors.size() + 1);
            colors.emplace(offset, 1);
            stack.push_back({offset, at, count, named});
            if (!protected_storage)
                add(out, at + 4, 4);
            ++out.records;
        };
        enter(0);
        while (!stack.empty()) {
            step();
            auto& frame = stack.back();
            if (frame.index == frame.count) {
                colors.at(frame.offset) = 2;
                stack.pop_back();
                continue;
            }
            const auto entry = frame.at + 16 + 8ull * frame.index;
            const auto name = value(entry), destination = value(entry + 4);
            require(bool(name & 0x80000000u) == (frame.index < frame.named), "resource name/ID partition disagrees");
            ++frame.index;
            if (name & 0x80000000u) {
                const auto offset = name & 0x7fffffffu;
                require(!(offset & 1), "unaligned resource name");
                const auto at = relative(offset, 2);
                block(offset, 2ull + value(at, 2) * 2ull, 1);
            }
            const auto offset = destination & 0x7fffffffu;
            if (destination & 0x80000000u) {
                const auto known = colors.find(offset);
                require(known == colors.end() || known->second != 1, "cyclic resource directories");
                if (known == colors.end())
                    enter(offset);
            } else {
                require(!(offset & 3), "unaligned resource leaf");
                const auto at = block(offset, 16, 2);
                const auto size = value(at + 4);
                if (size) {
                    capacity(payloads.size() + 1);
                    payloads.push_back({file(value(at), size), size});
                }
            }
        }
        for (const auto& payload : payloads) {
            step();
            auto next = blocks.lower_bound(payload.offset);
            require(next == blocks.end() || payload.offset + payload.size <= next->first,
                    "resource payload aliases directory records", PeRuleState::Conflict);
            require(next == blocks.begin() || std::prev(next)->second.end <= payload.offset,
                    "resource payload aliases directory records", PeRuleState::Conflict);
        }
        if (protected_storage)
            *protected_storage = std::move(payloads);
    }
    std::vector<MaskSpan> secondary_storage()
    {
        // Padding must not swallow payloads merely because their directory
        // root lives elsewhere. Read-only recognition does not enable a rule.
        std::vector<MaskSpan> spans;
        PeRuleFinding resource;
        resources(resource, &spans);
        const auto d = directory(6);
        if (d.size) {
            require(d.size % 28 == 0, "debug directory size is not a multiple of 28");
            const auto table = file(d.rva, d.size);
            for (std::uint64_t offset = 0; offset < d.size; offset += 28) {
                step();
                const auto size = value(table + offset + 16), rva = value(table + offset + 20),
                           pointer = value(table + offset + 24);
                if (!size) {
                    require(!rva && !pointer, "empty debug payload has a nonzero address");
                    continue;
                }
                require(rva || pointer, "debug payload has no address");
                const auto actual = rva ? file(rva, size) : 0;
                require(!rva || !pointer || actual == pointer, "debug RVA and file pointer disagree",
                        PeRuleState::Conflict);
                const auto start = pointer ? pointer : actual;
                require(backed(start, size), "debug payload exceeds file", PeRuleState::MissingBacking);
                capacity(spans.size() + 1);
                spans.push_back({start, size});
            }
        }
        PeRuleFinding symbols;
        coff_symbols(symbols);
        for (const auto& span : symbols.file_spans) {
            capacity(spans.size() + 1);
            spans.push_back(span);
        }
        return spans;
    }
    void unclaimed(MaskSpan candidate, const std::vector<MaskSpan>& protected_storage)
    {
        no_directory(candidate);
        for (const auto& span : protected_storage) {
            step();
            require(!overlaps(candidate, span), "padding aliases a resource/debug/COFF payload", PeRuleState::Conflict);
        }
    }
    void debug(PeRuleFinding& out, bool timestamps)
    {
        const auto d = directory(6);
        if (!d.size)
            return;
        require(d.size % 28 == 0, "debug directory size is not a multiple of 28");
        const auto at = file(d.rva, d.size);
        no_executable_or_header({at, d.size});
        no_directory({at, d.size}, 6);
        if (!timestamps)
            add(out, optional_ + 96 + 6 * 8, 8);
        for (std::uint64_t offset = 0; offset < d.size; offset += 28) {
            step();
            ++out.records;
            const auto entry = at + offset;
            if (timestamps) {
                add(out, entry + 4, 4);
                continue;
            }
            const auto size = value(entry + 16), rva = value(entry + 20), pointer = value(entry + 24);
            if (size) {
                require(rva || pointer, "debug payload has no address");
                const auto at_rva = rva ? file(rva, size) : 0;
                const auto payload = pointer ? pointer : at_rva;
                require(backed(payload, size), "debug payload exceeds file", PeRuleState::MissingBacking);
                require(!rva || !pointer || at_rva == pointer, "debug RVA and file pointer disagree",
                        PeRuleState::Conflict);
                no_executable_or_header({payload, size});
                require(!overlaps({payload, size}, {at, d.size}), "debug payload aliases directory",
                        PeRuleState::Conflict);
                no_directory({payload, size}, 6);
                add(out, payload, size);
            } else
                require(!rva && !pointer, "empty debug payload has a nonzero address");
            // Timestamp has its own independent rule. All other directory
            // record bytes and the optional-header locator belong to data.
            add(out, entry, 4);
            add(out, entry + 8, 20);
        }
    }
    void coff_symbols(PeRuleFinding& out)
    {
        const auto at = value(pe_ + 12), count = value(pe_ + 16);
        require(bool(at) == bool(count), "inconsistent COFF symbol pointer and count");
        if (!count)
            return;
        const auto strings = at + 18ull * count;
        const auto string_size = value(strings);
        require(string_size >= 4 && backed(at, 18ull * count + string_size), "truncated COFF symbol/string table",
                PeRuleState::MissingBacking);
        const MaskSpan range{at, 18ull * count + string_size};
        no_executable_or_header(range);
        no_directory(range);
        for (std::uint64_t index = 0; index < count;) {
            step();
            ++out.records;
            const auto entry = at + 18ull * index;
            const auto auxiliaries = value(entry + 17, 1);
            require(auxiliaries < count - index, "COFF auxiliary slots exceed table");
            if (value(entry) == 0) {
                const auto name = value(entry + 4);
                require(name >= 4 && name < string_size, "COFF string offset outside table");
                auto end = strings + name;
                while (end < strings + string_size && value(end, 1)) {
                    step();
                    ++end;
                }
                require(end < strings + string_size, "unterminated COFF symbol name");
            }
            index += 1ull + auxiliaries;
        }
        add(out, pe_ + 12, 8);
        add(out, range.offset, range.size);
    }
    void rich(PeRuleFinding& out)
    {
        std::vector<MaskSpan> candidates;
        bool marker = false;
        for (std::uint64_t end = 64; end + 8 <= pe_; end += 4) {
            step();
            if (value(end) != 0x68636952)
                continue; // Rich
            marker = true;
            const auto key = value(end + 4);
            for (std::uint64_t begin = 64; begin + 16 <= end; begin += 4) {
                step();
                if ((end - begin - 16) % 8 || (value(begin) ^ key) != 0x536e6144 || value(begin + 4) != key ||
                    value(begin + 8) != key || value(begin + 12) != key)
                    continue;
                capacity(candidates.size() + 1);
                candidates.push_back({begin, end + 8 - begin});
            }
        }
        require(!marker || !candidates.empty(), "Rich marker lacks a complete DanS/XOR block");
        require(candidates.size() <= 1, "multiple Rich header candidates", PeRuleState::Conflict);
        if (!candidates.empty()) {
            add(out, candidates[0].offset, candidates[0].size);
            out.records = 1;
        }
    }
    void certificates(PeRuleFinding& out)
    {
        const auto d = directory(4);
        if (!d.size)
            return;
        require(!(d.rva & 7) && !(d.size & 7), "unaligned certificate table");
        require(backed(d.rva, d.size), "certificate table exceeds file", PeRuleState::MissingBacking);
        require(d.rva >= mapped_end_, "certificate table aliases mapped storage", PeRuleState::Conflict);
        std::uint64_t offset = 0;
        while (offset < d.size) {
            step();
            ++out.records;
            require(d.size - offset >= 8, "truncated certificate record");
            const auto length = value(std::uint64_t{d.rva} + offset);
            require(length >= 8 && ((std::uint64_t{length} + 7) & ~7ull) <= d.size - offset,
                    "certificate record length exceeds table");
            offset += (std::uint64_t{length} + 7) & ~7ull;
        }
        no_directory({d.rva, d.size}, 4);
        add(out, optional_ + 96 + 4 * 8, 8);
        add(out, d.rva, d.size);
    }
    void scan(PeRuleFinding& out)
    {
        switch (out.rule) {
        case DiffMaskRule::CoffTimestamp:
            add(out, pe_ + 8, 4);
            out.records = 1;
            break;
        case DiffMaskRule::Checksum:
            add(out, optional_ + 64, 4);
            out.records = 1;
            break;
        case DiffMaskRule::ResourceTimestamps:
            resources(out);
            break;
        case DiffMaskRule::DebugTimestamps:
            debug(out, true);
            break;
        case DiffMaskRule::DebugData:
            debug(out, false);
            break;
        case DiffMaskRule::CoffSymbols:
            coff_symbols(out);
            break;
        case DiffMaskRule::RichHeader:
            rich(out);
            break;
        case DiffMaskRule::HeaderSlack: {
            std::optional<std::uint64_t> first;
            for (const auto& s : image_.sections())
                if (s.raw_size)
                    first = std::min(first.value_or(s.raw_offset), std::uint64_t{s.raw_offset});
            const auto end = first.value_or(image_.header_size());
            require(table_ <= end, "section table exceeds header storage");
            if (table_ < end) {
                const auto protected_storage = secondary_storage();
                unclaimed({table_, end - table_}, protected_storage);
                add(out, table_, end - table_);
                out.records = 1;
            }
            break;
        }
        case DiffMaskRule::SectionPadding: {
            const auto protected_storage = secondary_storage();
            for (const auto& s : image_.sections()) {
                step();
                if (!s.virtual_size || s.raw_size <= s.virtual_size)
                    continue;
                const MaskSpan range{std::uint64_t{s.raw_offset} + s.virtual_size, s.raw_size - s.virtual_size};
                unclaimed(range, protected_storage);
                add(out, range.offset, range.size);
                ++out.records;
            }
            break;
        }
        case DiffMaskRule::Overlay:
            if (mapped_end_ < bytes_.size()) {
                add(out, mapped_end_, bytes_.size() - mapped_end_);
                out.records = 1;
            }
            break;
        case DiffMaskRule::Certificates:
            certificates(out);
            break;
        case DiffMaskRule::Count:
            break;
        }
    }

  public:
    Scanner(const PeImage& image, const LinkedOptions& options, std::size_t& work, const NativeTaskControl* control)
        : image_(image), options_(options), work_(work), control_(control), bytes_(image.bytes())
    {
        pe_ = value(0x3c);
        optional_ = pe_ + 24;
        table_ = optional_ + value(pe_ + 20, 2) + 40ull * image.sections().size();
        directories_ = value(optional_ + 92);
        mapped_end_ = image.header_size();
        for (const auto& s : image.sections())
            if (s.raw_size)
                mapped_end_ = std::max(mapped_end_, std::uint64_t{s.raw_offset} + s.raw_size);
    }
    std::array<PeRuleFinding, diff_mask_rule_count> run()
    {
        std::array<PeRuleFinding, diff_mask_rule_count> result;
        for (std::size_t i = 0; i < result.size(); ++i) {
            auto& out = result[i];
            out.rule = static_cast<DiffMaskRule>(i);
            if (!options_.rules.enabled[i] || !options_.masks_enabled.value_or(options_.mask_policy.enabled))
                continue;
            try {
                step();
                scan(out);
                out.file_spans = united(std::move(out.file_spans));
                for (const auto& s : out.file_spans)
                    out.detected_bytes += s.size;
                if (!out.detected_bytes)
                    out.state = PeRuleState::NotPresent;
                else if (out.detected_bytes > options_.mask_policy.confirmation_bytes &&
                         !options_.rules.confirmed_large[i])
                    out.state = PeRuleState::ConfirmationRequired;
                else {
                    out.state = PeRuleState::Applied;
                    out.applied_bytes = out.detected_bytes;
                }
            } catch (const RuleFailure& error) {
                out.state = error.state;
                out.diagnostic = error.text;
                out.file_spans.clear();
                out.detected_bytes = out.applied_bytes = 0;
            }
        }
        return result;
    }
};
} // namespace
std::array<PeRuleFinding, diff_mask_rule_count> scan_pe_mask_rules(const PeImage& image, const LinkedOptions& options,
                                                                   std::size_t& work, const NativeTaskControl* control)
{
    return Scanner(image, options, work, control).run();
}
} // namespace pe_rules
} // namespace diffzilla::diff
