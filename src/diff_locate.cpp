#include "diff_locate.hpp"
#include "compiler_fill.hpp"
#include "diff_project.hpp"
#include "diff_project_weak.hpp"
#include "diff_unnamed_data.hpp"
#include "image_table_leads.hpp"
#include "named_index.hpp"
#include "switch_storage_v2.hpp"
#include "x86_decoder.hpp"
#include <Zydis/Zydis.h>
#include <algorithm>
#include <map>
#include <mutex>
#include <tuple>
#include <unordered_map>

namespace diffzilla::diff
{
namespace
{
thread_local std::uint64_t decoded_work = 0;
std::uint32_t mix(std::uint32_t hash, std::uint32_t value) noexcept
{
    return (hash ^ value) * 16777619u;
}
struct Decoded
{
    std::vector<std::uint32_t> shapes;
    std::vector<std::uint32_t> ends; // Byte offset after each instruction.
    std::vector<bool> returns, jumps; // Jumps are the ones without a condition.
};
Decoded decode(std::span<const std::byte> code, std::size_t limit, bool stop_at_failure, bool stop_at_leave = false)
{
    Decoded out;
    auto decoder = detail::code_decoder();
    for (std::size_t at = 0; at < code.size() && out.shapes.size() < limit;)
    {
        ++decoded_work;
        ZydisDecodedInstruction ins;
        ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, code.data() + at, code.size() - at, &ins, operands)))
        {
            if (stop_at_failure)
                break;
            ++at; // Unmapped gaps can hold data: resynchronize on the next byte.
            continue;
        }
        // Mnemonic, operand kinds and registers; values that relocation or
        // layout changes (immediates, displacements) never enter the shape.
        std::uint32_t hash = mix(2166136261u, ins.mnemonic);
        for (unsigned n = 0; n < ins.operand_count_visible; ++n)
        {
            const auto &operand = operands[n];
            hash = mix(hash, operand.type);
            if (operand.type == ZYDIS_OPERAND_TYPE_REGISTER)
                hash = mix(hash, operand.reg.value);
            if (operand.type == ZYDIS_OPERAND_TYPE_MEMORY)
            {
                hash = mix(hash, operand.mem.base);
                hash = mix(hash, operand.mem.index);
                hash = mix(hash, operand.mem.scale);
                hash = mix(hash, operand.mem.segment);
            }
        }
        out.shapes.push_back(hash);
        at += ins.length;
        out.ends.push_back(static_cast<std::uint32_t>(at));
        out.returns.push_back(ins.meta.category == ZYDIS_CATEGORY_RET);
        out.jumps.push_back(ins.meta.category == ZYDIS_CATEGORY_UNCOND_BR);
        if (stop_at_leave && (out.returns.back() || out.jumps.back()))
            break;
    }
    return out;
}
std::vector<std::uint32_t> sorted(std::vector<std::uint32_t> values)
{
    std::ranges::sort(values);
    return values;
}
double bag_similarity(const std::vector<std::uint32_t> &a, const std::vector<std::uint32_t> &b) noexcept
{
    std::size_t common = 0;
    for (std::size_t i = 0, j = 0; i < a.size() && j < b.size();)
    {
        if (a[i] == b[j])
            ++common, ++i, ++j;
        else if (a[i] < b[j])
            ++i;
        else
            ++j;
    }
    return a.empty() && b.empty() ? 0 : 2.0 * common / double(a.size() + b.size());
}
std::size_t common_subsequence(std::span<const std::uint32_t> a, std::span<const std::uint32_t> b,
                               const NativeTaskControl *control)
{
    std::vector<std::uint32_t> previous(b.size() + 1), current(b.size() + 1);
    for (const auto value : a)
    {
        detail::task_checkpoint(control);
        for (std::size_t j = 0; j < b.size(); ++j)
            current[j + 1] = value == b[j] ? previous[j] + 1 : std::max(previous[j + 1], current[j]);
        std::swap(previous, current);
    }
    return previous[b.size()];
}
} // namespace

std::uint64_t locate_decode_work() noexcept
{
    return decoded_work;
}

std::vector<std::uint32_t> instruction_shapes(std::span<const std::byte> code, std::size_t limit)
{
    return decode(code, limit, true).shapes;
}

struct LocateIndex::SeedGap
{
    struct Cell
    {
        std::uint32_t shape = 0, length = 0;
    };
    std::shared_ptr<const std::vector<std::byte>> bytes;
    std::mutex mutex;
    std::unordered_map<std::uint32_t, Cell> decoded;
};
std::pair<std::vector<std::uint32_t>, std::vector<std::uint32_t>> LocateIndex::seed_prefix(
    const Entry &entry, std::size_t count, const NativeTaskControl *control)
{
    if (count <= entry.shape.size())
        return {{entry.shape.begin(), entry.shape.begin() + count}, {entry.ends.begin(), entry.ends.begin() + count}};
    std::vector<std::uint32_t> shapes, ends;
    auto &gap = *entry.seed_gap;
    std::lock_guard lock(gap.mutex);
    auto at = entry.seed_offset;
    while (at < gap.bytes->size() && shapes.size() < count)
    {
        detail::task_checkpoint(control);
        auto found = gap.decoded.find(at);
        if (found == gap.decoded.end())
        {
            const auto decoded = decode(std::span(*gap.bytes).subspan(at), 1, true);
            SeedGap::Cell cell;
            if (!decoded.shapes.empty())
                cell = {decoded.shapes[0], decoded.ends[0]};
            found = gap.decoded.emplace(at, cell).first;
        }
        if (!found->second.length)
            break;
        shapes.push_back(found->second.shape);
        at += found->second.length;
        ends.push_back(at - entry.seed_offset);
    }
    return {std::move(shapes), std::move(ends)};
}

LocateIndex::LocateIndex(const ProjectReadView &model, const PeImage &image, std::span<const LocateCode> mapped,
                         LocateLimits limits, const NativeTaskControl *control)
    : limits_(limits)
{
    const auto backed = [&](std::uint32_t rva, std::uint64_t size) {
        return size && image.file_offset(Rva{rva}, size);
    };
    for (const auto &code : mapped)
    {
        detail::task_checkpoint(control);
        auto shape = decode(code.bytes, limits.instructions, true).shapes;
        if (shape.empty())
            continue;
        auto bag = sorted(shape);
        entries_.push_back({{true, code.symbol, code.name, code.rva, static_cast<std::uint32_t>(code.bytes.size()), 0},
                            std::move(shape),
                            std::move(bag),
                            {}});
    }
    // Executable storage that no contribution owns.
    std::vector<std::pair<std::uint32_t, std::uint32_t>> owned, merged;
    for (const auto &c : model.contributions())
        owned.emplace_back(c.rva.value,
                           static_cast<std::uint32_t>(std::min<std::uint64_t>(c.rva.value + c.size, UINT32_MAX)));
    // Named code cuts the seed gaps too; never rescan a named body as unnamed.
    for (const auto &code : mapped)
        if (!code.bytes.empty())
            owned.emplace_back(code.rva, static_cast<std::uint32_t>(std::min<std::uint64_t>(
                                             std::uint64_t(code.rva) + code.bytes.size(), UINT32_MAX)));
    std::ranges::sort(owned);
    for (const auto &range : owned)
        if (!merged.empty() && range.first <= merged.back().second)
            merged.back().second = std::max(merged.back().second, range.second);
        else
            merged.push_back(range);
    std::size_t seeds = 0, seed_budget = 0;
    for (const auto &section : image.sections())
        if (section.characteristics & 0x20000020u)
            seed_budget += std::min(loaded_section_size(section), section.raw_size);
    std::vector<std::uint32_t> named_starts;
    for (const auto &symbol : model.symbols())
        if (symbol.rva && !symbol.name.empty())
            named_starts.push_back(symbol.extent_start().value);
    // Watcom puts a function's jump tables in front of it. A segment then starts at the table, and the code after it.
    const auto profile = toolchain_profile(model.toolchain());
    const auto tables = detail::image_table_leads(model, image, control);
    for (const auto &lead : tables.leads)
        named_starts.push_back(lead.start());
    for (const auto &unproven : tables.unproven)
        named_starts.push_back(unproven.table);
    std::ranges::sort(named_starts);
    named_starts.erase(std::unique(named_starts.begin(), named_starts.end()), named_starts.end());
    const auto scan_segment = [&](std::uint32_t at, std::uint32_t gap_end) {
        detail::task_checkpoint(control);
        if (!backed(at, gap_end - at))
            return;
        auto bytes = image.read(Rva{at}, gap_end - at);
        // Seeds: the first code after leading fill, and after each return
        // followed by fill. No instruction starts with an address, so a
        // relocation at the start of one is the slot of a table.
        const auto step = profile.function_fill.alignment;
        const auto skip = [&](std::uint32_t offset) {
            const auto rest = [&] { return std::span<const std::byte>(bytes).subspan(offset); };
            for (;;) {
                std::uint32_t length = 0;
                if (step)
                    length = static_cast<std::uint32_t>(detail::compiler_fill_size(rest(), at + offset, profile, true));
                else if (offset < bytes.size() && detail::fill_byte(bytes[offset]))
                    length = 1;
                if (!length && rest().size() >= 4 && std::ranges::binary_search(tables.fields, at + offset))
                    length = 4;
                if (!length)
                    return offset;
                offset += length;
            }
        };
        const auto first = skip(0);
        if (first >= bytes.size())
            return;
        std::vector<std::uint32_t> starts{first};
        // Watcom's fill and tables would throw the decoder off, so it starts again after each of them.
        for (auto from = step ? first : 0; from < bytes.size();)
        {
            const auto decoded = decode(std::span<const std::byte>(bytes).subspan(from), bytes.size(), false, step != 0);
            const auto begin = from;
            from = static_cast<std::uint32_t>(bytes.size());
            for (std::size_t n = 0; n < decoded.ends.size(); ++n)
            {
                const auto end = begin + decoded.ends[n];
                if (!(decoded.returns[n] || (step && decoded.jumps[n])) || end >= bytes.size())
                    continue;
                // The next function can also start at once, if this one ends where Watcom aligns functions. A function
                // can also end in a jump to another one: fill after a jump shows that, as Watcom aligns no labels.
                const auto next = skip(end);
                if (next < bytes.size() && (next > end || (step && decoded.returns[n] && (at + end) % step == 0)))
                    starts.push_back(next);
                if (step)
                    from = next;
            }
        }
        std::ranges::sort(starts);
        starts.erase(std::unique(starts.begin(), starts.end()), starts.end());
        const auto seed_bytes = std::make_shared<const std::vector<std::byte>>(std::move(bytes));
        auto seed_gap = std::make_shared<SeedGap>();
        seed_gap->bytes = seed_bytes;
        for (const auto offset : starts)
        {
            if (++seeds > seed_budget)
                throw ExportLimitError("Locate seed limit exceeded");
            Entry entry{
                {false, {}, {}, at + offset, gap_end - at - offset, 0}, {}, {}, {}, seed_bytes, offset, seed_gap};
            auto prefix = seed_prefix(entry, 64, control);
            if (prefix.first.empty())
                continue;
            entry.shape = std::move(prefix.first);
            entry.ends = std::move(prefix.second);
            entry.bag = sorted(entry.shape);
            entries_.push_back(std::move(entry));
        }
    };
    const auto scan = [&](std::uint32_t at, std::uint32_t end) {
        auto cut = std::ranges::upper_bound(named_starts, at);
        for (; cut != named_starts.end() && *cut < end; ++cut)
        {
            scan_segment(at, *cut);
            at = *cut;
        }
        if (at < end)
            scan_segment(at, end);
    };
    for (const auto &section : image.sections())
    {
        if ((section.characteristics & 0x20000020u) == 0)
            continue; // Executable storage only.
        const auto end =
            section.rva + std::min(section.virtual_size, section.raw_size);
        auto cursor = section.rva;
        for (const auto &[first, last] : merged)
        {
            if (last <= cursor)
                continue;
            if (first >= end)
                break;
            if (first > cursor)
                scan(cursor, first);
            cursor = std::max(cursor, last);
        }
        if (cursor < end)
            scan(cursor, end);
    }
}

std::vector<LocateCandidate> LocateIndex::locate(std::span<const std::byte> base_code,
                                                 const NativeTaskControl *control) const
{
    return locate(base_code, limits_, control);
}
std::vector<LocateCandidate> LocateIndex::locate(std::span<const std::byte> base_code, LocateLimits limits,
                                                 const NativeTaskControl *control) const
{
    const auto base = instruction_shapes(base_code, limits.instructions);
    if (base.empty())
        return {};
    const auto bag = sorted(base);
    const auto short_count = std::min(std::size_t{64}, base.size());
    const auto short_bag = sorted(std::vector<std::uint32_t>(base.begin(), base.begin() + short_count));
    // Shortlist by an order-free instruction bag, then rank by the longest
    // common instruction subsequence over the same instruction count.
    std::vector<std::pair<double, const Entry *>> shortlist;
    for (const auto &entry : entries_)
    {
        detail::task_checkpoint(control);
        const auto count = entry.candidate.mapped ? entry.shape.size() : std::min(base.size(), entry.shape.size());
        const auto base_count = entry.candidate.mapped ? base.size() : short_count;
        if (count * 2 < base_count || count > base_count * 2)
            continue;
        const auto candidate_bag =
            entry.candidate.mapped
                ? entry.bag
                : sorted(std::vector<std::uint32_t>(entry.shape.begin(), entry.shape.begin() + count));
        shortlist.emplace_back(bag_similarity(entry.candidate.mapped ? bag : short_bag, candidate_bag), &entry);
    }
    const auto keep = std::min(shortlist.size(), limits.shortlist);
    std::partial_sort(shortlist.begin(), shortlist.begin() + keep, shortlist.end(), [](const auto &a, const auto &b) {
        if (a.first != b.first)
            return a.first > b.first;
        return std::tie(a.second->candidate.rva, a.second->candidate.symbol) <
               std::tie(b.second->candidate.rva, b.second->candidate.symbol);
    });
    shortlist.resize(keep);
    std::vector<LocateCandidate> out;
    for (const auto &[prefilter, entry] : shortlist)
    {
        detail::task_checkpoint(control);
        if (auto candidate = score(*entry, base, control))
            out.push_back(std::move(*candidate));
    }
    std::ranges::stable_sort(out, [](const auto &a, const auto &b) { return a.similarity > b.similarity; });
    if (out.size() > limits.results)
        out.resize(limits.results);
    return out;
}
std::optional<LocateCandidate> LocateIndex::score(const Entry &entry, std::span<const std::uint32_t> base,
                                                  const NativeTaskControl *control)
{
    auto candidate = entry.candidate;
    const auto seed = candidate.mapped ? std::pair<std::vector<std::uint32_t>, std::vector<std::uint32_t>>{}
                                       : seed_prefix(entry, base.size(), control);
    const auto shape = candidate.mapped ? std::span(entry.shape) : std::span(seed.first);
    if (shape.empty())
        return {};
    if (!candidate.mapped)
        candidate.size = seed.second.back();
    const auto common = common_subsequence(base, shape, control);
    candidate.similarity = 100.0 * 2.0 * double(common) / double(base.size() + shape.size());
    return candidate;
}
LocateIndex::Ranking LocateIndex::rank_for_picker(std::span<const std::byte> bytes,
                                                  const NativeTaskControl *control) const
{
    Ranking ranking;
    ranking.base = instruction_shapes(bytes, limits_.instructions);
    if (ranking.base.empty())
        return ranking;
    // The sorted instruction bag is the fingerprint. A candidate with an
    // unlike size or fingerprint stays in the ranking for later pages.
    const auto base_bag = sorted(ranking.base);
    const auto short_bag = sorted({ranking.base.begin(), ranking.base.begin() +
        std::min(std::size_t{64}, ranking.base.size())});
    struct Ranked { double similarity; std::uint32_t address; std::size_t index; };
    std::vector<Ranked> ranked;
    ranked.reserve(entries_.size());
    for (const auto &entry : entries_)
    {
        detail::task_checkpoint(control);
        const auto &bag = entry.candidate.mapped ? base_bag : short_bag;
        ranked.push_back({bag_similarity(bag, entry.bag), entry.candidate.rva,
                          static_cast<std::size_t>(&entry - entries_.data())});
    }
    std::ranges::sort(ranked, [](const auto &a, const auto &b) {
        return std::tuple{-a.similarity, a.address, a.index} < std::tuple{-b.similarity, b.address, b.index};
    });
    ranking.order.reserve(ranked.size());
    for (const auto &entry : ranked)
        ranking.order.push_back(entry.index);
    return ranking;
}
std::vector<LocateCandidate> LocateIndex::rank_page(const Ranking &ranking, std::size_t offset, std::size_t count,
                                                   const NativeTaskControl *control) const
{
    std::vector<LocateCandidate> page;
    for (const auto index : std::span(ranking.order).subspan(offset, std::min(count, ranking.order.size() - offset)))
    {
        detail::task_checkpoint(control);
        if (auto candidate = score(entries_[index], ranking.base, control))
            page.push_back(std::move(*candidate));
    }
    return page;
}
namespace
{
std::vector<LocateCode> named_code(const std::shared_ptr<const detail::NamedSymbolIndex> &names, const PeImage &image,
                                   const NativeTaskControl *control)
{
    const auto &model = names->model();
    const Listing listing(model, &image);
    detail::FunctionStorageReads storage(model, image, control);
    ProjectWeakReads weak;
    std::shared_ptr<const ProjectReplicaRoutes> routes;
    if (model.required_features().contains("replicated-definitions"))
        routes = project_replica_routes(model, image, control);
    std::optional<GroupedSectionNames> grouped;
    if (model.required_features().contains("grouped-section-names"))
        grouped = grouped_section_names(model, {}, control);
    std::vector<LocateCode> out;
    for (const auto &symbol : model.symbols())
    {
        detail::task_checkpoint(control);
        if (symbol.kind != SymbolKind::Function || !symbol.rva || symbol.name.empty())
            continue;
        try
        {
            auto input =
                symbol.contribution_id.empty()
                    ? ownerless_ranking_input(model, image, listing, symbol.id, *names, {}, control)->input
                    : project_symbol_input(model, image, listing, symbol.id, {}, control, true, {}, {}, nullptr,
                                           routes.get(), grouped ? &*grouped : nullptr, nullptr, &storage, &weak);
            // Jump tables in front of the entry are no instructions.
            input.bytes.erase(input.bytes.begin(), input.bytes.begin() + std::min<std::size_t>(input.lead, input.bytes.size()));
            if (!input.bytes.empty())
                out.push_back({symbol.id, symbol.name, symbol.rva->value, std::move(input.bytes)});
        }
        catch (const ValidationError &)
        {
        }
    }
    return out;
}
} // namespace
LocateIndex::LocateIndex(const std::shared_ptr<const detail::NamedSymbolIndex> &names, const PeImage &image,
                         const NativeTaskControl *control)
    : LocateIndex(names->model(), image, named_code(names, image, control), LocateLimits{}, control)
{
    model_ = names->model();
    names_ = names;
    image_ = std::make_shared<const PeImage>(image);
    for (const auto &symbol : names->model().symbols())
        if (!symbol.contribution_id.empty())
            owned_.insert(symbol.id);
}
std::shared_ptr<const LocateIndex> shared_locate_index(const std::shared_ptr<const detail::NamedSymbolIndex> &names,
                                                       const PeImage &image, const NativeTaskControl *control)
{
    return names->locate_index([&] { return std::make_shared<const LocateIndex>(names, image, control); }, control);
}
std::vector<PairCandidate> locate_one(const LocateIndex &index, const SymbolInput &yours, LocateLimits limits,
                                      const NativeTaskControl *control, const Object *object)
{
    auto shortlist_limits = limits;
    shortlist_limits.results = limits.shortlist;
    const auto ranked = index.locate(std::span(yours.bytes).subspan(std::min<std::size_t>(yours.lead, yours.bytes.size())),
                                     shortlist_limits, control);
    auto names = index.names_.lock();
    if (!names && index.image_)
        names = detail::shared_named_index(index.model_, *index.image_, control);
    std::vector<PairCandidate> result;
    std::optional<Listing> listing;
    if (names)
        listing.emplace(names->model(), index.image_.get());
    for (const auto &candidate : ranked)
    {
        detail::task_checkpoint(control);
        if (candidate.similarity < limits.minimum_similarity)
            continue;
        PairCandidate row;
        static_cast<LocateCandidate &>(row) = candidate;
        row.kind = candidate.symbol.empty() ? "unnamed" : index.owned_.contains(candidate.symbol) ? "owned" : "named";
        if (names)
            try
            {
                const auto &model = names->model();
                auto rebuilt = yours;
                resolve_reference_addresses(rebuilt, model, control);
                SymbolInput target;
                if (!candidate.mapped)
                {
                    target.storage = Storage::Code;
                    target.address = index.image_->image_base() + std::uint64_t(candidate.rva);
                    target.size = candidate.size;
                    target.bytes = index.image_->read(Rva{candidate.rva}, candidate.size);
                    target.extent_source = ExtentSource::FromObject;
                }
                else if (index.owned_.contains(candidate.symbol))
                    target = project_symbol_input(model, *index.image_, *listing, candidate.symbol, {}, control, true);
                else
                {
                    const auto original =
                        ownerless_ranking_input(model, *index.image_, *listing, candidate.symbol, *names, {}, control);
                    target =
                        complete_with_object(*original, rebuilt, *index.image_, *listing, *names, control).original;
                }
                resolve_reference_addresses(rebuilt, model, control, reference_unit(model, target));
                trim_fill(target, rebuilt, true, model.toolchain(), control);
                if (object)
                    match_unnamed_data(target, rebuilt, *object, *index.image_, model.toolchain(), control);
                auto options = limits.comparison.value_or(configured_options(model.diff_configuration()));
                options.mask_settings_resolved = true;
                options.row_limit = 0;
                row.strict_percent = strict_score(compare(target, rebuilt, options, control), false);
            }
            catch (const ValidationError &)
            {
            }
        result.push_back(std::move(row));
    }
    std::ranges::stable_sort(result, [](const auto &a, const auto &b) {
        if (a.strict_percent != b.strict_percent)
            return a.strict_percent.value_or(-1) > b.strict_percent.value_or(-1);
        if (a.similarity != b.similarity)
            return a.similarity > b.similarity;
        if (a.rva != b.rva)
            return a.rva < b.rva;
        return a.symbol < b.symbol;
    });
    for (std::size_t n = 0; n < result.size(); ++n)
    {
        const auto equal = [&](std::size_t other) {
            return result[n].strict_percent == result[other].strict_percent &&
                   result[n].similarity == result[other].similarity;
        };
        result[n].tied = (n && equal(n - 1)) || (n + 1 < result.size() && equal(n + 1));
    }
    if (result.size() > limits.results)
        result.resize(limits.results);
    return result;
}
} // namespace diffzilla::diff
