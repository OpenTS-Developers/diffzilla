#include "constant_ranges.hpp"
#include "diffzilla/task.hpp"
#include <algorithm>
#include <map>
#include <set>

namespace diffzilla::diff
{
namespace
{
std::string hexadecimal(std::uint64_t value)
{
    constexpr char digits[] = "0123456789ABCDEF";
    std::string out;
    do out.insert(out.begin(), digits[value & 15]); while (value >>= 4);
    return "0x" + out;
}
std::uint32_t value_at(std::span<const std::byte> bytes, std::size_t at)
{
    std::uint32_t value = 0;
    for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(bytes[at + n]) << (8 * n);
    return value;
}
struct Reason {
    std::string code, text;
    friend bool operator==(const Reason&, const Reason&) = default;
};
const Reason only_contents{"constants-not-referenced",
    "Only the bytes are the same: nothing in this module leads to them in the original, so they can belong to the module beside it."};
const Reason changed{"constants-differ",
    "The bytes differ from your object. The constants on both sides belong to this module, so these bytes do too: the original has another constant here."};
const Reason inserted{"constants-differ",
    "Your object has nothing here. The constants on both sides belong to this module, so these bytes do too: the original has a constant that your object lacks."};
const Reason end_unknown{"constants-end-unknown", "The bytes differ from your object, so nothing shows how far this module's constants go."};
const Reason disorder{"constants-disorder",
    "Functions of this object lead to its constants in another order than your object has them, so nothing shows where they are."};
const Reason one_place{"constants-one-reference",
    "Only one constant shows this place, and what uses it is not identical."};
const Reason away_from_others{"constants-one-reference",
    "Only one constant shows this place, and several others of this object are together elsewhere, so the original can use an equal constant of another module."};

// The strings of a source file are text. Its numbers and tables rarely look like it.
bool printable(std::byte value)
{
    const auto c = std::to_integer<unsigned>(value);
    return (c >= 0x20 && c < 0x7f) || c == '\t' || c == '\n' || c == '\r';
}

// What one stretch of your section is under one distance.
struct Cell {
    std::uint32_t begin = 0, end = 0;
    bool same = false;
    Reason pointer; // Set if a pointer in it leads elsewhere, or nobody knows where.
};
struct Run {
    std::int64_t distance = 0; // From an offset in your section to the address in the original.
    std::vector<ConstantPlace> places;
    std::uint32_t first() const { return places.front().offset; }
    std::uint32_t last() const { return places.back().offset; }
    bool strong() const
    {
        std::set<std::uint32_t> offsets;
        for (const auto& place : places) {
            if (place.identical) return true;
            offsets.insert(place.offset);
        }
        return offsets.size() > 1;
    }
};

class SectionLayout
{
public:
    SectionLayout(const Object& object, std::size_t index, const PeImage& image, const ConstantSurroundings& around)
        : object_(object), section_(object.sections()[index]), index_(static_cast<std::uint32_t>(index)), image_(image), around_(around)
    {
        if ((section_.storage != Storage::Data && section_.storage != Storage::ReadOnlyData) || section_.selection || !section_.size) return;
        bytes_ = object.bytes(section_);
        if (bytes_.size() != section_.size) return;
        // A reference behind a name leads to that name. Only what is in front of the first one has none.
        end_ = section_.size;
        for (const auto symbol : object.section_symbols(index))
            if (const auto& record = object.symbols()[symbol]; !record.section_symbol) end_ = std::min(end_, record.value);
        for (const auto& address : object.incoming_addresses(index))
            if (address.offset < end_) starts_.insert(address.offset);
        if (end_) starts_.insert(0);
        starts_.insert(end_);
        pointer_.resize(end_);
        for (const auto& field : section_.relocations)
            for (std::uint64_t n = field.offset; n < std::min<std::uint64_t>(field.offset + 4ull, end_); ++n) pointer_[static_cast<std::size_t>(n)] = true;
    }
    bool empty() const { return !end_; }
    // The part of your section without a name has this offset.
    bool contains(std::int64_t offset) const { return offset >= 0 && offset < end_; }
    // The original has the constant that is at this offset there.
    bool same_at(std::uint32_t offset, std::uint32_t rva) const { return look(offset, next(offset), std::int64_t{rva} - offset).same; }

    std::vector<ConstantRange> lay(std::vector<ConstantPlace> places)
    {
        ranges_.clear();
        for (const auto& place : places)
            if (place.offset < end_) starts_.insert(place.offset);
        // A text without a reference is a constant of its own, so what is known of the one in front of it says nothing about it.
        for (auto at = starts_.begin(); *at < end_; ++at)
            if (const auto cut = constant_end(*at, *std::next(at)); cut < *std::next(at)) starts_.insert(cut);
        std::erase_if(places, [&](const ConstantPlace& place) {
            return place.compare && (place.offset >= end_ || !look(place.offset, next(place.offset), std::int64_t{place.rva} - place.offset).same);
        });
        std::ranges::sort(places, [](const auto& a, const auto& b) {
            return std::tuple(a.offset, a.rva, !a.identical) < std::tuple(b.offset, b.rva, !b.identical);
        });
        drop_copies(places);
        const auto lone = take_lone(places);
        std::vector<Run> runs;
        bool ordered = true;
        for (std::size_t n = 0; n < places.size(); ++n) {
            const auto distance = std::int64_t{places[n].rva} - places[n].offset;
            if (n && (places[n].offset == places[n - 1].offset ? places[n].rva != places[n - 1].rva : places[n].rva <= places[n - 1].rva)) ordered = false;
            if (runs.empty() || runs.back().distance != distance) runs.push_back({distance, {}});
            runs.back().places.push_back(places[n]);
        }
        if (runs.empty()) return {};
        if (!ordered) {
            // Show the user each place by itself. None of them says anything about the bytes beside it.
            std::set<std::uint64_t> shown;
            for (const auto& run : runs)
                for (const auto& place : run.places) {
                    if (place.offset >= end_ || !shown.insert(place.rva).second) continue;
                    const auto cell = look(place.offset, next(place.offset), run.distance);
                    add(cell.begin, cell.end, place.rva, cell.end - cell.begin, ConstantBasis::Contents, disorder, false);
                }
            return std::move(ranges_);
        }
        std::uint32_t taken = 0; // Your bytes up to here are done,
        std::uint64_t original = 0; // and the original's up to here.
        for (std::size_t n = 0; n < runs.size(); ++n) {
            const auto& run = runs[n];
            const auto weak = run.strong() || seconded(run) ? Reason{} : one_place;
            // In front of the first place: back over equal bytes, to the previous run or to the start.
            std::vector<Cell> front;
            for (auto at = std::min(run.first(), end_); at > taken;) {
                const auto begin = *std::prev(starts_.lower_bound(at));
                auto cell = look(std::max(begin, taken), at, run.distance);
                if (!cell.same || static_cast<std::uint64_t>(cell.begin + run.distance) < original) break;
                at = cell.begin;
                front.push_back(std::move(cell));
            }
            std::ranges::reverse(front);
            const auto front_begin = front.empty() ? std::min(run.first(), end_) : front.front().begin;
            if (n) {
                // Between two runs everything belongs to the module, and what is left over is what changed.
                const auto start = static_cast<std::uint64_t>(front_begin + run.distance);
                if (start > original) add(taken, front_begin, static_cast<std::uint32_t>(original), start - original, ConstantBasis::Position,
                                          taken == front_begin ? inserted : changed, true);
                for (const auto& cell : front) add(cell, run.distance, ConstantBasis::References, weak);
            } else {
                if (front_begin > 0) unknown_end(*std::prev(starts_.lower_bound(front_begin)), front_begin, run.distance);
                const auto first = std::ranges::find_if(front, [&](const Cell& cell) { return referenced(cell, run.distance); });
                for (auto at = front.begin(); at != front.end(); ++at)
                    at < first ? add(*at, run.distance, ConstantBasis::Contents, only_contents) : add(*at, run.distance, ConstantBasis::References, weak);
            }
            // From the first place to the last one.
            auto at = std::min(run.first(), end_);
            while (at < end_ && at <= run.last()) {
                auto cell = look(at, next(at), run.distance);
                at = cell.end;
                add(cell, run.distance, cell.same ? ConstantBasis::References : ConstantBasis::Position, cell.same ? weak : changed);
            }
            // Behind it.
            std::vector<Cell> back;
            const auto limit = n + 1 < runs.size() ? std::min(runs[n + 1].first(), end_) : end_;
            const auto original_limit = n + 1 < runs.size() ? runs[n + 1].places.front().rva : UINT32_MAX;
            for (; at < limit; at = back.back().end) {
                auto cell = look(at, std::min(next(at), limit), run.distance);
                if (!cell.same || cell.end + run.distance > original_limit) break;
                back.push_back(std::move(cell));
            }
            if (n + 1 < runs.size()) {
                for (const auto& cell : back) add(cell, run.distance, ConstantBasis::References, weak);
            } else {
                std::size_t proved = 0;
                // A named variable behind the constants, at the same distance, is the other side.
                for (std::size_t k = 0; k < back.size(); ++k) if (referenced(back[k], run.distance)) proved = k + 1;
                for (std::size_t k = 0; k < back.size(); ++k)
                    k < proved ? add(back[k], run.distance, ConstantBasis::References, weak)
                               : add(back[k], run.distance, ConstantBasis::Contents, only_contents);
                if (at < end_) unknown_end(at, next(at), run.distance);
            }
            taken = at;
            original = static_cast<std::uint64_t>(at + run.distance);
        }
        for (const auto& place : lone) {
            const std::uint64_t begin = place.rva, end = begin + (next(place.offset) - place.offset);
            if (std::ranges::any_of(ranges_, [&](const auto& range) { return range.rva < end && begin < range.rva + range.size; })) continue;
            const auto cell = look(place.offset, next(place.offset), std::int64_t{place.rva} - place.offset);
            if (cell.same) add(cell, std::int64_t{place.rva} - place.offset, ConstantBasis::References, away_from_others);
        }
        std::ranges::stable_sort(ranges_, {}, [](const auto& range) { return std::pair(range.offset, range.rva); });
        return std::move(ranges_);
    }

private:
    std::uint32_t next(std::uint32_t at) const { return *starts_.upper_bound(at); }
    // Behind the zero of a text, or `at` if no text is there.
    std::uint32_t text_end(std::uint32_t at, std::uint32_t end) const
    {
        for (auto n = at; n < end && !pointer_[n]; ++n) {
            if (bytes_[n] == std::byte{}) return n == at ? at : n + 1;
            if (!printable(bytes_[n])) break;
        }
        return at;
    }
    // Where the constant at `at` ends, if another one can follow it before `end`.
    std::uint32_t constant_end(std::uint32_t at, std::uint32_t end) const
    {
        if (auto text = text_end(at, end); text != at) {
            // The next module can't start before the next aligned address, so the zeros up to there are still this module's.
            const auto aligned = section_.alignment.value_or(1) >= 4 ? (std::uint64_t{text} + 3) & ~3ull : text;
            while (text < end && text < aligned && !pointer_[text] && bytes_[text] == std::byte{}) ++text;
            return text;
        }
        // Nothing gives the size of a number or a table, but texts can follow it. One of four letters is no chance.
        const auto can_start = [&](std::uint32_t n) { return bytes_[n - 1] == std::byte{} || (n - at) % 4 == 0; };
        for (auto n = at + 1; n < end; ++n) {
            auto behind = n;
            while (behind < end && !pointer_[behind] && printable(bytes_[behind])) ++behind;
            if (behind < end && !pointer_[behind] && bytes_[behind] == std::byte{})
                for (; n + 4 <= behind; ++n) if (can_start(n)) return n;
            n = behind;
        }
        if (bytes_[end - 1] != std::byte{}) return end;
        auto texts = end;
        while (texts > at + 1 && !pointer_[texts - 1] && (bytes_[texts - 1] == std::byte{} || printable(bytes_[texts - 1]))) --texts;
        for (; texts < end; ++texts)
            if (printable(bytes_[texts]) && can_start(texts)) return texts;
        return end;
    }
    // Code of the module leads to another constant at the same distance, although the comparison didn't match that one.
    bool seconded(const Run& run) const
    {
        for (auto at = starts_.begin(); at != starts_.end() && *at < end_;) {
            const auto begin = *at++;
            if (begin == run.first() || !around_.referenced(static_cast<std::uint64_t>(begin + run.distance), static_cast<std::uint64_t>(*at + run.distance))) continue;
            if (look(begin, *at, run.distance).same) return true;
        }
        return false;
    }
    bool referenced(const Cell& cell, std::int64_t distance) const
    {
        return around_.referenced(static_cast<std::uint64_t>(cell.begin + distance), static_cast<std::uint64_t>(cell.end + distance));
    }
    std::string text(std::uint32_t offset) const { return section_.name + "+" + hexadecimal(offset); }
    // Equal text twice in the original: a function of the original can use another copy than yours does. It says nothing
    // against the others if it is between two of them and its bytes agree there as well.
    void drop_copies(std::vector<ConstantPlace>& places) const
    {
        std::map<std::int64_t, std::set<std::uint32_t>> offsets;
        for (const auto& place : places) offsets[std::int64_t{place.rva} - place.offset].insert(place.offset);
        if (offsets.size() < 2) return;
        const auto best = std::ranges::max_element(offsets, {}, [](const auto& entry) { return entry.second.size(); });
        std::erase_if(places, [&](const ConstantPlace& place) {
            const auto distance = std::int64_t{place.rva} - place.offset;
            if (distance == best->first || offsets.at(distance).size() * 2 > best->second.size() || place.offset >= end_
                || place.offset < *best->second.begin() || place.offset > *best->second.rbegin()) return false;
            return look(place.offset, next(place.offset), best->first).same;
        });
    }
    // One wrong match is enough for a place at a distance of its own. If several constants agree on another distance, such a
    // place counts only between two of them.
    std::vector<ConstantPlace> take_lone(std::vector<ConstantPlace>& places) const
    {
        std::map<std::int64_t, Run> runs;
        for (const auto& place : places) {
            auto& run = runs[std::int64_t{place.rva} - place.offset];
            run.distance = std::int64_t{place.rva} - place.offset;
            run.places.push_back(place);
        }
        std::set<std::int64_t> several;
        for (const auto& [distance, run] : runs)
            if (run.first() != run.last()) several.insert(distance);
        if (several.empty()) return {};
        for (const auto& [distance, run] : runs)
            if (seconded(run)) several.insert(distance);
        std::vector<ConstantPlace> lone;
        const auto known = [&](const ConstantPlace& place) { return several.contains(std::int64_t{place.rva} - place.offset); };
        std::erase_if(places, [&](const ConstantPlace& place) {
            if (known(place)) return false;
            const bool before = std::ranges::any_of(runs, [&](const auto& run) {
                return several.contains(run.first) && run.second.first() < place.offset && run.second.places.front().rva < place.rva;
            });
            const bool behind = std::ranges::any_of(runs, [&](const auto& run) {
                return several.contains(run.first) && run.second.last() > place.offset && run.second.places.back().rva > place.rva;
            });
            if (before && behind) return false;
            if (place.offset < end_) lone.push_back(place);
            return true;
        });
        lone.erase(std::unique(lone.begin(), lone.end(), [](const auto& a, const auto& b) { return a.offset == b.offset && a.rva == b.rva; }), lone.end());
        return lone;
    }
    Cell look(std::uint32_t begin, std::uint32_t end, std::int64_t distance) const
    {
        Cell cell{begin, end, false, {}};
        const auto start = begin + distance;
        if (start < 0 || start + (end - begin) > UINT32_MAX || !image_.file_offset(Rva{static_cast<std::uint32_t>(start)}, end - begin)) return cell;
        const auto original = image_.read(Rva{static_cast<std::uint32_t>(start)}, end - begin);
        std::vector<bool> pointer(end - begin);
        for (const auto& field : section_.relocations) {
            if (field.offset + 4ull <= begin || field.offset >= end) continue;
            if (field.offset < begin || field.offset + 4ull > end || field.raw_type != 6) return cell;
            for (unsigned n = 0; n < 4; ++n) pointer[field.offset - begin + n] = true;
            const auto value = value_at(original, field.offset - begin);
            const auto known = around_.place_of(field.target);
            if (value < image_.image_base()) return cell;
            if (known) {
                if (std::int64_t{*known} + field.addend != std::int64_t{value} - image_.image_base()) return cell;
            } else if (cell.pointer.code.empty())
                cell.pointer = pointer_reason(field);
        }
        for (std::size_t n = 0; n < original.size(); ++n)
            if (!pointer[n] && original[n] != bytes_[begin + n]) return cell;
        cell.same = true;
        return cell;
    }
    // What is unsure about a pointer to something that the mapping does not have. find_constant_ranges checks one to constants.
    Reason pointer_reason(const Relocation& field) const
    {
        const auto& target = object_.symbols()[field.target];
        const auto start = "The pointer at " + text(field.offset) + " leads to ";
        const auto* section = target.section_symbol && target.section ? &object_.sections()[*target.section] : nullptr;
        if (!section || section->storage == Storage::Code)
            return {"constants-pointer", start + target.name +
                " in your object, and the mapping does not have it, so nothing shows that it leads to the same place."};
        if (section->storage != Storage::Bss) return {};
        return {"constants-pointer", start + "a variable without a name in " + section->name + ", so nothing shows that it leads to the same place."};
    }
    void unknown_end(std::uint32_t begin, std::uint32_t end, std::int64_t distance)
    {
        const auto start = begin + distance;
        if (start >= 0) add(begin, end, static_cast<std::uint32_t>(start), end - begin, ConstantBasis::Contents, end_unknown, false);
    }
    void add(const Cell& cell, std::int64_t distance, ConstantBasis basis, const Reason& reason)
    {
        add(cell.begin, cell.end, static_cast<std::uint32_t>(cell.begin + distance), cell.end - cell.begin, basis,
            cell.pointer.code.empty() ? reason : cell.pointer, true);
    }
    void add(std::uint32_t begin, std::uint32_t end, std::uint32_t rva, std::uint64_t size, ConstantBasis basis, const Reason& reason, bool selectable)
    {
        if (!size) return;
        auto obstacles = around_.obstacles(rva, rva + size);
        std::ranges::sort(obstacles, [](const auto& a, const auto& b) { return std::tuple(!a.own, a.begin, a.code, a.reason) < std::tuple(!b.own, b.begin, b.code, b.reason); });
        std::uint64_t at = rva;
        const auto piece = [&](std::uint64_t from, std::uint64_t to) {
            if (from >= to) return;
            ConstantRange range{index_, begin, end, static_cast<std::uint32_t>(from), to - from, basis, reason.code, reason.text, selectable, reason.code.empty(), {}};
            if (size == end - begin) {
                range.offset = begin + static_cast<std::uint32_t>(from - rva);
                range.end = begin + static_cast<std::uint32_t>(to - rva);
            }
            for (const auto& obstacle : obstacles) {
                if (obstacle.own || obstacle.begin >= to || obstacle.end <= from) continue;
                // What the user can't choose says more than what they have to check.
                if (range.selectable || !obstacle.selectable) { range.code = obstacle.code; range.reason = obstacle.reason; }
                range.selectable = range.selectable && obstacle.selectable;
                if (!range.selectable) break;
            }
            if (basis != ConstantBasis::Position && size == end - begin)
                for (const auto& field : section_.relocations)
                    if (field.offset >= range.offset && field.offset + 4ull <= range.end && field.raw_type == 6)
                        range.fields.push_back({static_cast<std::uint32_t>(range.rva + (field.offset - range.offset)), 0, field.target, field.addend});
            if (!ranges_.empty()) {
                auto& last = ranges_.back();
                if (last.end == range.offset && last.rva + last.size == range.rva && last.basis == range.basis && last.code == range.code
                    && last.reason == range.reason && last.selectable == range.selectable && last.proved == range.proved) {
                    last.end = range.end;
                    last.size += range.size;
                    last.fields.insert(last.fields.end(), range.fields.begin(), range.fields.end());
                    return;
                }
            }
            ranges_.push_back(std::move(range));
        };
        for (const auto& obstacle : obstacles) {
            if (!obstacle.own) continue;
            piece(at, std::min(obstacle.begin, std::uint64_t{rva} + size));
            at = std::max(at, obstacle.end);
        }
        piece(at, std::uint64_t{rva} + size);
    }

    const Object& object_;
    const Section& section_;
    std::uint32_t index_ = 0;
    const PeImage& image_;
    const ConstantSurroundings& around_;
    std::span<const std::byte> bytes_;
    std::uint32_t end_ = 0;
    std::vector<bool> pointer_; // The bytes that a relocation fills.
    std::set<std::uint32_t> starts_;
    std::vector<ConstantRange> ranges_;
};
} // namespace

std::vector<ConstantRange> find_constant_ranges(const Object& object, const PeImage& image, std::vector<ConstantPlace> places,
                                                const ConstantSurroundings& around, const NativeTaskControl* control)
{
    std::map<std::uint32_t, SectionLayout> sections;
    for (std::size_t index = 0; index < object.sections().size(); ++index)
        if (SectionLayout layout(object, index, image, around); !layout.empty()) sections.emplace(static_cast<std::uint32_t>(index), std::move(layout));
    std::map<std::uint32_t, std::vector<ConstantRange>> found;
    // A pointer in a range that is certain shows where another section is, so go on until nothing new comes.
    for (std::size_t round = 0; round <= sections.size(); ++round) {
        std::vector<ConstantPlace> shown;
        for (auto& [index, layout] : sections) {
            detail::task_checkpoint(control);
            std::vector<ConstantPlace> own;
            std::ranges::copy_if(places, std::back_inserter(own), [&](const auto& place) { return place.section == index; });
            if (own.empty()) continue;
            auto& ranges = found[index] = layout.lay(std::move(own));
            for (auto& range : ranges)
                for (auto& field : range.fields) {
                    const auto value = value_at(image.read(Rva{field.source}, 4), 0);
                    if (value < image.image_base()) continue;
                    field.leads_to = value - image.image_base();
                    const auto& target = object.symbols()[field.target];
                    if (!range.code.empty() || !target.section_symbol || !target.section || field.addend < 0 || field.addend > UINT32_MAX) continue;
                    const ConstantPlace place{static_cast<std::uint32_t>(*target.section), static_cast<std::uint32_t>(target.value + field.addend), field.leads_to, true, true};
                    if (sections.contains(place.section) && std::ranges::find(places, place) == places.end()) shown.push_back(place);
                }
        }
        if (shown.empty()) break;
        for (const auto& place : shown)
            if (std::ranges::find(places, place) == places.end()) places.push_back(place);
    }
    // Such a pointer is right only if that section is really there.
    std::vector<ConstantRange> out;
    for (auto& [index, ranges] : found)
        for (auto& range : ranges) {
            for (const auto& field : range.fields) {
                const auto& target = object.symbols()[field.target];
                if (!range.code.empty() || !target.section_symbol || !target.section) continue;
                const auto section = static_cast<std::uint32_t>(*target.section);
                const auto offset = target.value + field.addend;
                const auto layout = sections.find(section);
                const auto other = found.find(section);
                const bool same = layout != sections.end() && layout->second.contains(offset) &&
                    layout->second.same_at(static_cast<std::uint32_t>(offset), field.leads_to);
                const bool lost = !same || (other != found.end() && std::ranges::any_of(other->second, [&](const auto& at) {
                    return offset >= at.offset && offset < at.end && (at.code == disorder.code || at.rva + (offset - at.offset) != field.leads_to);
                }));
                if (!lost) continue;
                range.proved = false;
                range.code = "constants-pointer";
                range.reason = "The pointer at " + object.sections()[index].name + "+" + hexadecimal(range.offset + (field.source - range.rva)) +
                    " leads to another place in " + object.sections()[section].name + " than in your object.";
            }
            out.push_back(std::move(range));
        }
    return out;
}
} // namespace diffzilla::diff
