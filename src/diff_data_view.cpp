#include "diffzilla/diff_data_view.hpp"
#include "diff_repeated_bases.hpp"
#include "diff_typed_value.hpp"
#include "../third_party/encoding-indexes/jis0208.hpp"
#include <algorithm>
#include <array>
#include <charconv>
#include <cstdlib>
#include <limits>
#include <map>
#include <set>

namespace diffzilla::diff {
namespace {
constexpr std::size_t input_limit = 64 * 1024 * 1024;
constexpr std::size_t retained_limit = 256 * 1024 * 1024;
struct Budget {
  std::size_t used = 0;
  void charge(std::size_t amount) {
    if (amount > retained_limit - used)
      throw ValidationError("The data view exceeded its memory limit");
    used += amount;
  }
};
std::string hex(std::uint64_t value, unsigned digits = 2) {
  constexpr char alphabet[] = "0123456789ABCDEF";
  std::string out;
  do {
    out.push_back(alphabet[value & 15]);
    value >>= 4;
  } while (value);
  while (out.size() < digits)
    out.push_back('0');
  std::ranges::reverse(out);
  return out;
}
std::string utf8(std::uint32_t cp) {
  std::string out;
  if (cp < 0x80)
    out.push_back(static_cast<char>(cp));
  else if (cp < 0x800) {
    out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
    out.push_back(static_cast<char>(0x80 | (cp & 63)));
  } else if (cp < 0x10000) {
    out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 63)));
    out.push_back(static_cast<char>(0x80 | (cp & 63)));
  } else {
    out.push_back(static_cast<char>(0xf0 | (cp >> 18)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 63)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 63)));
    out.push_back(static_cast<char>(0x80 | (cp & 63)));
  }
  return out;
}
std::string character(std::uint32_t cp) {
  switch (cp) {
  case 0:
    return "\\0";
  case 9:
    return "\\t";
  case 10:
    return "\\n";
  case 13:
    return "\\r";
  case '"':
    return "\\\"";
  case '\\':
    return "\\\\";
  default:
    break;
  }
  if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f) || cp == 0xa0 || cp == 0xad ||
      cp == 0x1680 || cp == 0x3000 || cp == 0x34f || cp == 0x61c ||
      cp == 0x180e || (cp >= 0x2000 && cp <= 0x200f) ||
      (cp >= 0x2028 && cp <= 0x202f) || (cp >= 0x2060 && cp <= 0x206f) ||
      (cp >= 0xd800 && cp <= 0xf8ff) || (cp >= 0xfe00 && cp <= 0xfe0f) ||
      cp == 0xfeff || (cp >= 0xfff9 && cp <= 0xffff) ||
      (cp >= 0xe0000 && cp <= 0xe0fff))
    return (cp > 0xffff ? "\\U" : "\\u") + hex(cp, cp > 0xffff ? 8 : 4);
  return utf8(cp);
}
struct MaskRanges {
  std::vector<MaskSpan> spans;
  bool contains(std::uint64_t at) const {
    const auto after =
        std::ranges::upper_bound(spans, at, {}, &MaskSpan::offset);
    return after != spans.begin() &&
           at < std::prev(after)->offset + std::prev(after)->size;
  }
  std::uint64_t count(std::uint64_t at, std::uint64_t size) const {
    std::uint64_t total = 0;
    auto first = std::ranges::upper_bound(spans, at, {}, &MaskSpan::offset);
    if (first != spans.begin())
      --first;
    for (; first != spans.end() && first->offset < at + size; ++first) {
      const auto start = std::max(at, first->offset),
                 end = std::min(at + size, first->offset + first->size);
      if (start < end)
        total += end - start;
    }
    return total;
  }
};
MaskRanges capture_masks(const std::vector<MaskSpan> &spans,
                         std::uint64_t bound, std::size_t limit,
                         Budget &budget) {
  if (spans.size() > limit)
    throw ValidationError("Data view mask range limit exceeded");
  budget.charge(spans.size() * sizeof(MaskSpan) * 2);
  MaskRanges out{spans};
  std::uint64_t previous = 0;
  for (const auto &span : out.spans) {
    if (!span.size || span.offset < previous || span.offset > bound ||
        span.size > bound - span.offset)
      throw ValidationError("Invalid data view mask geometry");
    previous = span.offset + span.size;
  }
  return out;
}
struct Captured {
  bool values_available = true;
  std::uint64_t size = 0;
  std::vector<std::byte> bytes;
  std::map<std::uint32_t, std::string> fields;
  // Fields whose target is read from the original's bytes: the mapping has no reference there.
  std::set<std::uint32_t> observed;
  // A weak field's text with its default as the target. A linked original has the default there.
  std::map<std::uint32_t, std::string> weak_defaults;
  // The weak fields that matched through their default under another name, so their row says why.
  std::set<std::uint32_t> settled;
};
std::string display_target(const std::string &target, std::int64_t addend) {
  // This spelling is display-only. Identity and repairs use the captured
  // Reference.
  auto name = target.substr(0, 4096);
  if (target.size() > name.size())
    name += "... [name truncated]";
  std::string safe;
  for (unsigned char c : name)
    safe += c < 32 || c >= 127 ? "\\x" + hex(c)
                               : std::string(1, static_cast<char>(c));
  const auto magnitude =
      addend < 0 ? std::uint64_t{0} - static_cast<std::uint64_t>(addend)
                 : static_cast<std::uint64_t>(addend);
  if (magnitude)
    safe += (addend < 0 ? " - 0x" : " + 0x") + hex(magnitude);
  return safe;
}
Captured capture(const SymbolInput &input, Budget &budget,
                 const NativeTaskControl *control) {
  if (input.size > input_limit || input.bytes.size() > input.size ||
      input.references.size() > 1000000)
    throw ValidationError("Data view input limit or geometry exceeded");
  budget.charge(input.bytes.size());
  Captured out;
  out.values_available = input.diagnostics.empty();
  out.size = input.size;
  out.bytes = input.bytes;
  for (const auto &ref : input.references) {
    detail::task_checkpoint(control);
    if (ref.state == ReferenceState::Rejected)
      continue;
    if (ref.width != 4 || ref.offset > input.size ||
        4 > input.size - ref.offset)
      throw ValidationError("Invalid data view reference field");
    if (ref.offset > input.bytes.size() || 4 > input.bytes.size() - ref.offset)
      continue;
    auto safe = display_target(ref.target_name, ref.addend);
    budget.charge(sizeof(std::pair<const std::uint32_t, std::string>) * 4 +
                  safe.size() * 2);
    if (!out.fields.emplace(ref.offset, std::move(safe)).second)
      throw ValidationError("Duplicate data view reference field");
    if (ref.state == ReferenceState::Observed)
      out.observed.insert(ref.offset);
    if (ref.weak_target && !ref.weak_target->fallback_weak) {
      auto fallback = display_target(ref.weak_target->fallback_name, ref.addend);
      budget.charge(sizeof(std::pair<const std::uint32_t, std::string>) * 4 +
                    fallback.size() * 2);
      out.weak_defaults.emplace(ref.offset, std::move(fallback));
    }
  }
  return out;
}
// The fields that can match a weak field's default: a link chose their target.
std::set<std::uint32_t> linked_fields(const SymbolInput &input, const Captured &shown, Budget &budget) {
  std::set<std::uint32_t> out;
  for (const auto &ref : input.references)
    if (!ref.weak_target && ref.target_address && ref.native_ordinary_override.empty() && shown.fields.contains(ref.offset)) {
      budget.charge(sizeof(std::uint32_t) * 12);
      out.insert(ref.offset);
    }
  return out;
}
const DataFieldOutcome *field_at(std::span<const DataFieldOutcome> fields,
                                 std::uint64_t at) {
  auto after =
      std::ranges::upper_bound(fields, at, {}, &DataFieldOutcome::offset);
  if (after == fields.begin())
    return nullptr;
  --after;
  return at < std::uint64_t(after->offset) + 4 ? &*after : nullptr;
}
const std::pair<const std::uint32_t, std::string> *
own_field(const Captured &input, std::uint64_t at) {
  const auto after = input.fields.upper_bound(static_cast<std::uint32_t>(at));
  if (after == input.fields.begin())
    return nullptr;
  const auto &value = *std::prev(after);
  return at < std::uint64_t(value.first) + 4 ? &value : nullptr;
}
struct Decoder {
  const Captured &input;
  StringEncoding encoding;
  struct Character {
    std::string text;
    unsigned bytes = 1;
    bool invalid = false;
  };
  Character decode(std::size_t at, std::size_t bound) const {
    const auto byte = [&](std::size_t offset) {
      return std::to_integer<unsigned>(input.bytes[offset]);
    };
    const auto first = byte(at);
    const auto invalid = [&] { return Character{"\\x" + hex(first), 1, true}; };
    if (encoding == StringEncoding::Ascii)
      return first > 127 ? invalid() : Character{character(first)};
    if (encoding == StringEncoding::Windows1252) {
      constexpr std::array<std::uint16_t, 32> c1 = {
          0x20ac, 0x81,   0x201a, 0x192,  0x201e, 0x2026, 0x2020, 0x2021,
          0x2c6,  0x2030, 0x160,  0x2039, 0x152,  0x8d,   0x17d,  0x8f,
          0x90,   0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014,
          0x2dc,  0x2122, 0x161,  0x203a, 0x153,  0x9d,   0x17e,  0x178};
      const auto cp = first >= 0x80 && first < 0xa0 ? c1[first - 0x80] : first;
      if (cp >= 0x80 && cp <= 0x9f)
        return invalid();
      return {character(cp)};
    }
    if (encoding == StringEncoding::Utf16Le) {
      if (at % 2 != 0 || bound - at < 2)
        return invalid();
      const auto word = first + (byte(at + 1) << 8);
      if (word >= 0xd800 && word <= 0xdbff) {
        if (bound - at >= 4) {
          const auto low = byte(at + 2) + (byte(at + 3) << 8);
          if (low >= 0xdc00 && low <= 0xdfff)
            return {
                character(0x10000 + ((word - 0xd800) << 10) + (low - 0xdc00)),
                4};
        }
        return {"\\u" + hex(word, 4), 2, true};
      }
      if (word >= 0xdc00 && word <= 0xdfff)
        return {"\\u" + hex(word, 4), 2, true};
      return {character(word), 2};
    }
    if (first <= 0x80)
      return {character(first)};
    if (first >= 0xa1 && first <= 0xdf)
      return {character(0xff61 + first - 0xa1)};
    if (!((first >= 0x81 && first <= 0x9f) ||
          (first >= 0xe0 && first <= 0xfc)) ||
        bound - at < 2)
      return invalid();
    const auto second = byte(at + 1);
    if (!((second >= 0x40 && second <= 0x7e) ||
          (second >= 0x80 && second <= 0xfc)))
      return invalid();
    const auto pointer = (first - (first < 0xa0 ? 0x81 : 0xc1)) * 188 +
                         (second - (second < 0x7f ? 0x40 : 0x41));
    if (pointer >= 8836 && pointer <= 10715)
      return {character(0xe000 + pointer - 8836), 2};
    const auto cp = encoding_data::jis0208[pointer];
    if (!cp)
      return second < 0x80
                 ? invalid()
                 : Character{"\\x" + hex(first) + "\\x" + hex(second), 2, true};
    return {character(cp), 2};
  }
};
// What one byte compares as when lining data up: its value, or which field's byte it is.
// A weak field counts as its default where the other side has the default and not the field's own name.
std::vector<std::uint32_t> alignment_symbols(const Captured &input, const Captured &other,
                                             const std::set<std::uint32_t> &other_linked) {
  std::set<std::string_view> names, linked;
  if (!input.weak_defaults.empty())
    for (const auto &[offset, name] : other.fields) {
      names.insert(name);
      if (other_linked.contains(offset))
        linked.insert(name);
    }
  std::vector<std::uint32_t> out(input.bytes.size());
  for (std::size_t at = 0; at < out.size(); ++at)
    out[at] = std::to_integer<std::uint32_t>(input.bytes[at]);
  for (const auto &[offset, name] : input.fields) {
    const auto weak = input.weak_defaults.find(offset);
    const bool as_default = weak != input.weak_defaults.end() && !names.contains(name) && linked.contains(weak->second);
    const auto hash = static_cast<std::uint32_t>(std::hash<std::string>{}(as_default ? weak->second : name)) | 0x100u;
    for (std::size_t n = 0; n < 4 && offset + n < out.size(); ++n)
      out[offset + n] = hash + static_cast<std::uint32_t>(n) * 0x200u;
  }
  return out;
}
struct AlignedRun {
  std::uint64_t left = 0, right = 0, left_size = 0, right_size = 0;
  bool equal = false;
};
// The fewest inserted and removed bytes (Myers), or nothing past a limit on how far the sides differ.
std::optional<std::vector<AlignedRun>>
align_symbols(std::span<const std::uint32_t> a, std::span<const std::uint32_t> b, Budget &budget,
              const NativeTaskControl *control) {
  constexpr std::int64_t limit = 2048;
  std::size_t prefix = 0;
  while (prefix < a.size() && prefix < b.size() && a[prefix] == b[prefix])
    ++prefix;
  std::size_t suffix = 0;
  while (suffix < a.size() - prefix && suffix < b.size() - prefix &&
         a[a.size() - 1 - suffix] == b[b.size() - 1 - suffix])
    ++suffix;
  const auto left = a.subspan(prefix, a.size() - prefix - suffix),
             right = b.subspan(prefix, b.size() - prefix - suffix);
  const auto n = static_cast<std::int64_t>(left.size()), m = static_cast<std::int64_t>(right.size());
  if (std::abs(n - m) > limit)
    return std::nullopt;
  std::vector<std::vector<std::int32_t>> trace;
  std::vector<std::int32_t> furthest(static_cast<std::size_t>(2 * limit + 3), 0);
  const auto at = [&](std::int64_t k) -> std::int32_t & { return furthest[static_cast<std::size_t>(k + limit + 1)]; };
  std::optional<std::int64_t> edits;
  for (std::int64_t d = 0; d <= limit && !edits; ++d) {
    detail::task_checkpoint(control);
    // The state before this round, which walking back needs.
    budget.charge(static_cast<std::size_t>(d + 1) * sizeof(std::int32_t));
    auto &before = trace.emplace_back();
    before.reserve(static_cast<std::size_t>(d + 1));
    for (std::int64_t k = -d + 1; k <= d - 1; k += 2)
      before.push_back(at(k));
    for (std::int64_t k = -d; k <= d; k += 2) {
      auto x = k == -d || (k != d && at(k - 1) < at(k + 1)) ? std::int64_t{at(k + 1)} : std::int64_t{at(k - 1)} + 1;
      auto y = x - k;
      while (x < n && y < m && left[static_cast<std::size_t>(x)] == right[static_cast<std::size_t>(y)]) {
        ++x;
        ++y;
      }
      at(k) = static_cast<std::int32_t>(x);
      if (x >= n && y >= m) {
        edits = d;
        break;
      }
    }
  }
  if (!edits)
    return std::nullopt;
  // Walk back from the end, collecting runs in reverse.
  std::vector<AlignedRun> reversed;
  const auto equal_run = [&](std::int64_t x, std::int64_t y, std::int64_t size) {
    if (size)
      reversed.push_back({prefix + static_cast<std::uint64_t>(x), prefix + static_cast<std::uint64_t>(y),
                          static_cast<std::uint64_t>(size), static_cast<std::uint64_t>(size), true});
  };
  const auto edit_run = [&](std::int64_t x, std::int64_t y, bool on_left) {
    if (!reversed.empty() && !reversed.back().equal) {
      auto &run = reversed.back();
      run.left = prefix + static_cast<std::uint64_t>(x);
      run.right = prefix + static_cast<std::uint64_t>(y);
      ++(on_left ? run.left_size : run.right_size);
    } else
      reversed.push_back({prefix + static_cast<std::uint64_t>(x), prefix + static_cast<std::uint64_t>(y),
                          on_left ? 1u : 0u, on_left ? 0u : 1u, false});
  };
  auto x = n, y = m;
  for (auto d = *edits; d > 0; --d) {
    const auto &before = trace[static_cast<std::size_t>(d)];
    const auto value = [&](std::int64_t k) { return std::int64_t{before[static_cast<std::size_t>((k + d - 1) / 2)]}; };
    const auto k = x - y;
    const bool insert = k == -d || (k != d && value(k - 1) < value(k + 1));
    const auto from = insert ? k + 1 : k - 1;
    const auto from_x = value(from), from_y = from_x - from;
    const auto start_x = insert ? from_x : from_x + 1;
    equal_run(start_x, start_x - k, x - start_x);
    edit_run(from_x, from_y, !insert);
    x = from_x;
    y = from_y;
  }
  equal_run(0, 0, x);
  std::vector<AlignedRun> forward;
  if (prefix)
    forward.push_back({0, 0, prefix, prefix, true});
  for (auto run = reversed.rbegin(); run != reversed.rend(); ++run) {
    // A few equal bytes between two changes are chance, usually zeros: they stay part of the change.
    if (run->equal && run->left_size < 4 && !forward.empty() && !forward.back().equal && run + 1 != reversed.rend()) {
      forward.back().left_size += run->left_size;
      forward.back().right_size += run->right_size;
      continue;
    }
    if (!run->equal && !forward.empty() && !forward.back().equal) {
      forward.back().left_size += run->left_size;
      forward.back().right_size += run->right_size;
      continue;
    }
    forward.push_back(*run);
  }
  if (suffix)
    forward.push_back({a.size() - suffix, b.size() - suffix, suffix, suffix, true});
  return forward;
}
// The target name and any addend, apart: only the name can be made readable.
std::pair<std::string_view, std::string_view> field_name_parts(std::string_view field) {
  for (const auto sign : {std::string_view(" + 0x"), std::string_view(" - 0x")})
    if (const auto at = field.rfind(sign); at != std::string_view::npos)
      return {field.substr(0, at), field.substr(at)};
  return {field, {}};
}
unsigned chunk(std::uint64_t at, std::uint64_t end, unsigned width) {
  if (width >= 4 && at % 4 == 0 && end - at >= 4)
    return 4;
  if (width >= 2 && at % 2 == 0 && end - at >= 2)
    return 2;
  return 1;
}
std::size_t plain_rows(std::uint64_t at, std::uint64_t end, unsigned width) {
  std::size_t count = 0;
  while (at < end && at % width) {
    at += chunk(at, end, width);
    ++count;
  }
  count += static_cast<std::size_t>((end - at) / width);
  at += (end - at) / width * width;
  while (at < end) {
    at += chunk(at, end, width);
    ++count;
  }
  return count;
}
} // namespace

DataView render_data_view(const SymbolInput &target, const SymbolInput &base,
                          const Result &physical, DataViewOptions options,
                          const NativeTaskControl *control) {
  detail::task_checkpoint(control);
  const auto &result =
      options.show_padding ? physical : scored_result(physical);
  if (options.row_limit > 100000 ||
      (options.word_size != 1 && options.word_size != 2 &&
       options.word_size != 4) ||
      options.mode < DataViewMode::Hex || options.mode > DataViewMode::Typed ||
      options.encoding < StringEncoding::Ascii ||
      options.encoding > StringEncoding::Utf16Le)
    throw ValidationError("Invalid data view options");
  if (!result.data_statistics || result.code_statistics)
    throw ValidationError("Data views require a positional-data comparison");
  if (target.storage == Storage::Bss || base.storage == Storage::Bss)
    throw ValidationError(
        "BSS uses reserved geometry; initialized-data views are unavailable");
  if (result.data_fields.size() > 1000000)
    throw ValidationError("Data view field limit exceeded");
  Budget budget;
  auto left = capture(target, budget, control),
       right = capture(base, budget, control);
  auto extent = std::max(left.size, right.size);
  if (result.data_statistics->target_bytes != left.size ||
      result.data_statistics->base_bytes != right.size)
    throw ValidationError("Data view inputs differ from comparison geometry");
  budget.charge(result.data_fields.size() * sizeof(DataFieldOutcome) * 2);
  const auto fields = result.data_fields;
  std::uint64_t previous = 0;
  std::size_t lcount = 0, rcount = 0;
  for (const auto &field : fields) {
    detail::task_checkpoint(control);
    if (field.offset < previous || field.offset > extent ||
        4 > extent - field.offset ||
        (!field.target_present && !field.base_present) ||
        (field.equal && !field.code_equal) ||
        field.target_present != left.fields.contains(field.offset) ||
        field.base_present != right.fields.contains(field.offset))
      throw ValidationError("The data view fields differ from those in the comparison");
    // Fields of the two sides can overlap, but each offset comes once and in order.
    previous = std::uint64_t(field.offset) + 1;
    lcount += field.target_present;
    rcount += field.base_present;
  }
  if (lcount != left.fields.size() || rcount != right.fields.size())
    throw ValidationError("Data view comparison omits reference fields");
  const auto settle = [](Captured &weak, std::uint32_t at, const Captured &plain, std::uint32_t there) {
    if (weak.weak_defaults.contains(at) && !plain.weak_defaults.contains(there) && weak.fields.at(at) != plain.fields.at(there))
      weak.settled.insert(at);
  };
  for (const auto &field : fields)
    if (field.equal && field.target_present && field.base_present) {
      settle(left, field.offset, right, field.offset);
      settle(right, field.offset, left, field.offset);
    }
  const bool masked = result.masked.has_value();
  MaskRanges left_masks, right_masks, left_excluded, right_excluded;
  if (masked) {
    const auto &m = *result.masked;
    left_masks =
        capture_masks(m.target_masks, left.bytes.size(), 65536, budget);
    right_masks =
        capture_masks(m.base_masks, right.bytes.size(), 65536, budget);
    left_excluded = capture_masks(m.target_excluded, left.size, 500000, budget);
    right_excluded = capture_masks(m.base_excluded, right.size, 500000, budget);
    if (left_masks.count(0, left.size) != m.target_masked_bytes ||
        right_masks.count(0, right.size) != m.base_masked_bytes)
      throw ValidationError(
          "The number of masked bytes differs from the comparison");
    for (const auto *own : {&left_masks, &right_masks}) {
      const auto &excluded =
          own == &left_masks ? left_excluded : right_excluded;
      for (const auto &span : own->spans)
        if (excluded.count(span.offset, span.size) != span.size)
          throw ValidationError("Data view mask lacks projected exclusion");
    }
  }
  MaskRanges left_padding, right_padding;
  const auto &policy = scored_result(physical);
  left_padding =
      capture_masks(policy.padding_target_excluded, left.size, 65536, budget);
  right_padding =
      capture_masks(policy.padding_base_excluded, right.size, 65536, budget);
  const bool has_policy = physical.policy != nullptr;
  if (!options.show_padding && has_policy) {
    const auto clip = [&](Captured &input, const MaskRanges &padding) {
      if (padding.spans.empty())
        return;
      if (padding.spans.size() != 1 ||
          padding.spans[0].offset + padding.spans[0].size != input.size)
        throw ValidationError(
            "The data view needs the tail bytes to show omitted padding");
      const auto end = padding.spans[0].offset;
      for (const auto &[offset, name] : input.fields) {
        (void)name;
        if (std::uint64_t(offset) + 4 > end)
          throw ValidationError("Omitted padding crosses a data-view field");
      }
      input.size = end;
      if (input.bytes.size() > end)
        input.bytes.resize(static_cast<std::size_t>(end));
    };
    clip(left, left_padding);
    clip(right, right_padding);
    extent = std::max(left.size, right.size);
  }
  const auto differs = [&](std::uint64_t at) {
    if (at >= left.bytes.size() || at >= right.bytes.size())
      return true;
    if (const auto *field = field_at(fields, at))
      return !field->equal;
    if (at == repeated_base_flag_offset && result.repeated_base_flag_ignored)
      return false;
    return left.bytes[static_cast<std::size_t>(at)] !=
           right.bytes[static_cast<std::size_t>(at)];
  };
  const auto effective_differs = [&](std::uint64_t at) {
    return differs(at) && !left_excluded.contains(at) &&
           !right_excluded.contains(at);
  };
  const auto span_effective_differs = [&](std::uint64_t at, unsigned size) {
    for (unsigned n = 0; n < size; ++n)
      if (effective_differs(at + n))
        return true;
    return false;
  };
  const auto span_differs = [&](std::uint64_t at, unsigned size) {
    for (unsigned n = 0; n < size; ++n)
      if (differs(at + n))
        return true;
    return false;
  };
  DataView out;
  if (options.prefer_fields && options.mode == DataViewMode::Hex && !fields.empty())
    options.mode = DataViewMode::Words;
  out.mode = options.mode;
  std::optional<DebugDataType> type;
  struct Label {
    std::uint64_t start, end;
    std::string text;
    std::array<std::optional<std::string>, 2> values;
    unsigned value_size = 0;
  };
  std::vector<Label> labels;
  const auto safe = [](std::string_view text) {
    std::string out;
    for (unsigned char c : text)
      out += c < 32 || c >= 127 ? "\\x" + hex(c)
                                : std::string(1, static_cast<char>(c));
    return out;
  };
  const auto capture_values = [&](Label& label, DebugValueKind kind, std::uint64_t size,
                                  std::optional<std::uint8_t> bit_offset = {},
                                  std::optional<std::uint8_t> bit_size = {},
                                  const DebugEnumerators* names = nullptr) {
    if (kind == DebugValueKind::Unknown || !size || size > (kind == DebugValueKind::Float80 ? 10u : 8u))
      return;
    label.value_size = static_cast<unsigned>(size);
    for (unsigned side = 0; side < 2; ++side) {
      const auto& input = side ? right : left;
      if (!input.values_available || label.start > input.size || size > input.size - label.start ||
          label.start > input.bytes.size() || size > input.bytes.size() - label.start)
        continue;
      // COFF addends and original pointer bytes are not linked literal values.
      const auto next = input.fields.lower_bound(static_cast<std::uint32_t>(label.start));
      if (own_field(input, label.start) || (next != input.fields.end() && next->first < label.start + size))
        continue;
      label.values[side] = format_debug_value(
          kind, std::span(input.bytes).subspan(static_cast<std::size_t>(label.start), static_cast<std::size_t>(size)),
          bit_offset, bit_size);
      // An enum value names its enumerator; an unnamed value stays a number.
      if (label.values[side] && names && !names->empty()) {
        std::int64_t number = 0;
        const auto& text = *label.values[side];
        const auto parsed = std::from_chars(text.data(), text.data() + text.size(), number);
        if (parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size()) {
          std::string named;
          for (const auto& [value, name] : *names)
            if (value == number)
              named += (named.empty() ? "" : "|") + safe(name);
          if (!named.empty())
            *label.values[side] += " (" + named + ")";
        }
      }
      if (label.values[side])
        budget.charge(label.values[side]->size() * 2);
    }
  };
  if (options.mode == DataViewMode::Typed) {
    if (!left.values_available || !right.values_available)
      out.annotations.push_back(
          "Numeric values are unavailable when reading the input produces diagnostics; raw bytes are still visible.");
    const auto* hint = base.debug_type ? &*base.debug_type : nullptr;
    if (hint && (hint->fields.size() > 4096 || hint->nested_fields.size() > 4096 || hint->type_name.size() > 4096 ||
                 hint->layout_diagnostic.size() > 4096 || hint->nested_layout_diagnostic.size() > 4096))
      throw ValidationError("Typed data layout limit exceeded");
    if (!hint || (!hint->size && hint->fields.empty())) {
      out.annotations.push_back(hint
          ? "Your object has no resolved CodeView layout; showing all raw bytes."
          : "Your object has no CodeView type here; showing all raw bytes.");
    } else {
      const auto &supplied = *hint;
      budget.charge(sizeof(DebugDataType) * 2 + supplied.type_name.size() * 8 +
                    (supplied.layout_diagnostic.size() + supplied.nested_layout_diagnostic.size()) * 8);
      for (const auto* typed_fields : {&supplied.fields, &supplied.nested_fields})
        for (const auto& f : *typed_fields) {
          detail::task_checkpoint(control);
          if (f.name.size() > 4096 || f.type_name.size() > 4096 || !supplied.size || f.offset > *supplied.size ||
              (f.size && *f.size > *supplied.size - f.offset))
            throw ValidationError("Invalid typed data member geometry");
          budget.charge(sizeof(DebugField) * 4 + 8 * (f.name.size() + f.type_name.size()));
        }
      type = supplied; // Own the layout before any progress callback.
      out.annotations.push_back(
          "CodeView layout from your object: " + safe(type->type_name) +
          ". Both sides use this layout for display. The original's layout has not been reviewed. "
          "This choice only affects the display.");
      if (!type->layout_complete)
        out.annotations.push_back("Partial layout: " +
                                  safe(type->layout_diagnostic));
      if (!type->nested_layout_diagnostic.empty())
        out.annotations.push_back("Nested layout partial: " + safe(type->nested_layout_diagnostic));
      std::vector<std::pair<std::uint64_t, std::uint64_t>> occupied;
      for (const auto* typed_fields : {&type->fields, &type->nested_fields})
        for (const auto& f : *typed_fields) {
          detail::task_checkpoint(control);
          const auto end = f.offset + std::min(f.size.value_or(1), *type->size - f.offset);
          std::string label = safe(f.name) + ": " + safe(f.type_name) + " @+" + hex(f.offset);
          if (f.bit_size && f.bit_offset)
            label += " bits " + std::to_string(*f.bit_offset) + ":" + std::to_string(*f.bit_size);
          labels.push_back({f.offset, end, std::move(label)});
          capture_values(labels.back(), f.value_kind, f.size.value_or(0), f.bit_offset, f.bit_size, &f.enumerators);
          if (f.size && typed_fields == &type->fields)
            occupied.emplace_back(f.offset, end);
        }
      if (!type->aggregate && type->size && type->value_kind != DebugValueKind::Unknown) {
        labels.push_back({0, *type->size, "<value>: " + safe(type->type_name) + " @+00"});
        capture_values(labels.back(), type->value_kind, *type->size, {}, {}, &type->enumerators);
      }
      if (type->aggregate && !type->union_layout && type->layout_complete &&
          !type->fields.empty() && type->size) {
        std::ranges::sort(occupied);
        std::uint64_t end = 0;
        for (const auto &span : occupied) {
          if (span.first > end)
            labels.push_back(
                {end, span.first, "probable padding (rebuilt layout)"});
          end = std::max(end, span.second);
        }
        if (end < *type->size)
          labels.push_back(
              {end, *type->size, "probable padding (rebuilt layout)"});
      }
      budget.charge(labels.size() * sizeof(Label) * 2);
    }
  }
  detail::task_progress(control, "data-view", 0, extent);
  if (has_policy)
    out.annotations.push_back(
        options.show_padding
            ? "Padding is visible and left out of the score."
            : "Padding is hidden and left out of the score.");
  // Fields that overlap, on one side or across them, make one line.
  struct FieldSpan {
    std::uint64_t offset = 0, size = 0;
  };
  std::vector<FieldSpan> field_spans;
  for (const auto &field : fields) {
    const auto end = std::uint64_t(field.offset) + 4;
    if (field_spans.empty() || field.offset >= field_spans.back().offset + field_spans.back().size) {
      field_spans.push_back({field.offset, 4});
      continue;
    }
    auto &last = field_spans.back();
    const auto last_end = last.offset + last.size;
    if (end <= last_end)
      continue;
    if (last.size + (end - last_end) <= 240)
      last.size = end - last.offset;
    else
      field_spans.push_back({last_end, end - last_end});
  }
  budget.charge(field_spans.size() * sizeof(FieldSpan) * 2);
  const auto span_at = [&](std::uint64_t offset) -> const FieldSpan * {
    const auto after = std::ranges::upper_bound(field_spans, offset, {}, &FieldSpan::offset);
    if (after == field_spans.begin())
      return nullptr;
    const auto &span = *std::prev(after);
    return offset < span.offset + span.size ? &span : nullptr;
  };
  if (options.mode == DataViewMode::Words) {
    std::uint64_t at = 0;
    for (const auto &span : field_spans) {
      detail::task_checkpoint(control);
      out.row_count += plain_rows(at, span.offset, options.word_size) + 1;
      at = span.offset + span.size;
    }
    out.row_count += plain_rows(at, extent, options.word_size);
  } else
    out.row_count = static_cast<std::size_t>((extent + 15) / 16);
  std::vector<std::uint64_t> typed_boundaries;
  if (options.mode == DataViewMode::Typed) {
    budget.charge((labels.size() * 2 + 2) * sizeof(std::uint64_t) * 2);
    typed_boundaries = {0, extent};
    for (const auto &label : labels) {
      if (label.start < extent)
        typed_boundaries.push_back(label.start);
      if (label.end < extent)
        typed_boundaries.push_back(label.end);
    }
    std::ranges::sort(typed_boundaries);
    typed_boundaries.erase(
        std::unique(typed_boundaries.begin(), typed_boundaries.end()),
        typed_boundaries.end());
    out.row_count = 0;
    for (std::size_t n = 1; n < typed_boundaries.size(); ++n)
      out.row_count +=
          (typed_boundaries[n] - typed_boundaries[n - 1] + 15) / 16;
  }
  std::array<std::uint64_t, 2> cursors{};
  std::size_t invalid_sequences = 0;
  const auto token = [&](Line &line, std::string text,
                         TokenKind kind = TokenKind::Text,
                         bool different = false, bool suppressed = false,
                         std::optional<std::uint32_t> field = {}) {
    budget.charge(sizeof(Token) * 2 + text.size() * 2);
    line.tokens.push_back({std::move(text), kind, different, suppressed, {}, field});
  };
  // The kinds of line the rows are made of. Which bytes differ and are masked depends on how the rows pair them.
  const auto own_range_differs = [](const auto &byte_differs, std::uint64_t start, unsigned size) {
    for (unsigned n = 0; n < size; ++n)
      if (byte_differs(start + n))
        return true;
    return false;
  };
  const auto field_name = [&](Line &line, const Captured &input, const auto &field, const auto &byte_differs,
                              const auto &byte_masked) {
    const auto [name, addend] = field_name_parts(field.second);
    const bool different = own_range_differs(byte_differs, field.first, 4), hidden = byte_masked(field.first, 4u);
    const auto first = line.tokens.size();
    token(line, std::string(name), TokenKind::Symbol, different, hidden, field.first);
    if (!addend.empty())
      token(line, std::string(addend), TokenKind::Text, different, hidden, field.first);
    if (input.settled.contains(field.first))
      token(line, " {weak -> " + std::string(field_name_parts(input.weak_defaults.at(field.first)).first) + "}",
            TokenKind::Text, different, hidden, field.first);
    if (input.observed.contains(field.first))
      for (auto at = first; at < line.tokens.size(); ++at)
        line.tokens[at].observed = true;
  };
  const auto chip = [&](Line &line, const Captured &input, const auto &field, bool continuation,
                        const auto &byte_differs, const auto &byte_masked) {
    token(line, continuation ? " <continued " : " <", TokenKind::Text);
    field_name(line, input, field, byte_differs, byte_masked);
    token(line, ">", TokenKind::Text);
  };
  const auto ascii_column = [&](Line &line, const Captured &input, const MaskRanges &padding, std::uint64_t start,
                                const auto &byte_differs, const auto &byte_masked) {
    token(line, " |");
    for (unsigned n = 0; n < line.length; ++n) {
      const auto pos = start + n;
      const auto byte = pos < input.bytes.size() ? std::to_integer<unsigned>(input.bytes[static_cast<std::size_t>(pos)]) : 0;
      const auto *own = own_field(input, pos);
      token(line,
            own                         ? "?"
            : pos >= input.bytes.size() ? "!"
            : byte >= 32 && byte < 127  ? std::string(1, static_cast<char>(byte))
                                        : ".",
            padding.contains(pos) ? TokenKind::Padding : TokenKind::String, byte_differs(pos), byte_masked(pos, 1u),
            own ? std::optional(own->first) : std::nullopt);
    }
    token(line, "|");
  };
  const auto hex_line = [&](Line &line, const Captured &input, const MaskRanges &padding, std::uint64_t start,
                            const auto &byte_differs, const auto &byte_masked) {
    for (unsigned n = 0; n < 16; ++n) {
      if (n && n % 4 == 0)
        token(line, " ");
      const auto pos = start + n;
      if (n >= line.length)
        token(line, "   ");
      else {
        const auto *own = own_field(input, pos);
        token(line,
              pos >= input.bytes.size() ? "!!"
              : own                     ? "??"
                                        : hex(std::to_integer<unsigned>(input.bytes[static_cast<std::size_t>(pos)])),
              padding.contains(pos) ? TokenKind::Padding : TokenKind::Number, byte_differs(pos), byte_masked(pos, 1u),
              own ? std::optional(own->first) : std::nullopt);
        token(line, " ");
      }
    }
    ascii_column(line, input, padding, start, byte_differs, byte_masked);
    auto first = input.fields.lower_bound(static_cast<std::uint32_t>(start));
    if (const auto *before = own_field(input, start); before && before->first < start)
      chip(line, input, *before, true, byte_differs, byte_masked);
    for (; first != input.fields.end() && first->first < start + line.length; ++first)
      chip(line, input, *first, false, byte_differs, byte_masked);
  };
  const auto has_own_field = [](const Captured &input, std::uint64_t start, unsigned size) {
    if (own_field(input, start))
      return true;
    const auto next = input.fields.lower_bound(static_cast<std::uint32_t>(start));
    return next != input.fields.end() && next->first < start + size;
  };
  // One line per field: its four bytes, held back as ??, and what it points at.
  const auto field_line = [&](Line &line, const Captured &input, const MaskRanges &padding, std::uint64_t start,
                              const auto &byte_differs, const auto &byte_masked) {
    token(line, line.length == 4 ? "dd " : "db ", TokenKind::Mnemonic);
    for (unsigned n = 0; n < line.length; ++n) {
      if (n)
        token(line, " ");
      const auto pos = start + n;
      const auto *own = own_field(input, pos);
      token(line,
            pos >= input.bytes.size() ? "!!"
            : own                     ? "??"
                                      : hex(std::to_integer<unsigned>(input.bytes[static_cast<std::size_t>(pos)])),
            own ? TokenKind::Text : padding.contains(pos) ? TokenKind::Padding : TokenKind::Number, byte_differs(pos),
            byte_masked(pos, 1u), own ? std::optional(own->first) : std::nullopt);
    }
    bool first = true;
    const auto named = [&](const auto &field) {
      token(line, first ? "  " : ", ");
      first = false;
      field_name(line, input, field, byte_differs, byte_masked);
    };
    if (const auto *before = own_field(input, start); before && before->first < start)
      named(*before);
    for (auto field = input.fields.lower_bound(static_cast<std::uint32_t>(start));
         field != input.fields.end() && field->first < start + line.length; ++field)
      named(*field);
  };
  // Plain bytes between fields: the value, and the bytes as text.
  const auto word_line = [&](Line &line, const Captured &input, const MaskRanges &padding, std::uint64_t start,
                             unsigned size, const auto &byte_differs, const auto &byte_masked) {
    if (line.length == size && (size == 1 || size == 2 || size == 4) && start + size <= input.bytes.size()) {
      std::uint64_t value = 0;
      for (unsigned n = 0; n < size; ++n)
        value |= std::uint64_t(std::to_integer<unsigned>(input.bytes[static_cast<std::size_t>(start + n)])) << (8 * n);
      token(line, size == 4 ? "dd " : size == 2 ? "dw " : "db ", TokenKind::Mnemonic);
      token(line, "0x" + hex(value, size * 2),
            padding.count(start, size) == size ? TokenKind::Padding : TokenKind::Number,
            own_range_differs(byte_differs, start, size), byte_masked(start, size));
      // Lines the text column up with a field's four bytes.
      token(line, std::string(11 - (2 + size * 2), ' '));
      ascii_column(line, input, padding, start, byte_differs, byte_masked);
      return;
    }
    token(line, "db ", TokenKind::Mnemonic);
    for (unsigned n = 0; n < line.length; ++n) {
      if (n)
        token(line, ", ");
      token(line,
            start + n < input.bytes.size() ? "0x" + hex(std::to_integer<unsigned>(input.bytes[static_cast<std::size_t>(start + n)]))
                                           : "<unbacked>",
            padding.contains(start + n) ? TokenKind::Padding : TokenKind::Number, byte_differs(start + n),
            byte_masked(start + n, 1u));
    }
  };
  // Realigned rows pair the two sides' own offsets, so they are built on their own.
  const bool realignable = options.realign && !masked && !result.repeated_base_flag_ignored && left.values_available && right.values_available &&
      left.bytes.size() == left.size && right.bytes.size() == right.size &&
      (options.mode == DataViewMode::Hex || options.mode == DataViewMode::Words);
  // A realign that was asked for and not done says why, so the rows are not taken as realigned.
  if (realignable && extent > 4 * 1024 * 1024)
    out.annotations.push_back("Rows are not realigned: realigning covers at most 4 MiB, and this data is " +
                              std::to_string(extent) + " bytes");
  if (realignable && extent <= 4 * 1024 * 1024) {
    budget.charge((left.bytes.size() + right.bytes.size()) * sizeof(std::uint32_t) * 2);
    const auto left_linked = right.weak_defaults.empty() ? std::set<std::uint32_t>{} : linked_fields(target, left, budget);
    const auto right_linked = left.weak_defaults.empty() ? std::set<std::uint32_t>{} : linked_fields(base, right, budget);
    const auto left_symbols = alignment_symbols(left, right, right_linked);
    auto right_symbols = alignment_symbols(right, left, left_linked);
    std::uint64_t positional = 0;
    for (std::size_t n = 0; n < std::min(left_symbols.size(), right_symbols.size()); ++n)
      positional += left_symbols[n] == right_symbols[n];
    const auto runs = align_symbols(left_symbols, right_symbols, budget, control);
    if (!runs)
      out.annotations.push_back("Rows are not realigned: the two sides differ in more than 2048 places, too many to line up");
    std::uint64_t paired = 0, one_sided = 0;
    if (runs)
      for (const auto &run : *runs) {
        if (run.equal)
          paired += run.left_size;
        one_sided += std::max(run.left_size, run.right_size) - std::min(run.left_size, run.right_size);
      }
    if (paired > positional && one_sided) {
      out.rows.clear();
      out.row_count = 0;
      out.realigned_bytes = one_sided;
      // Lining up needs one symbol for each field. Now that the fields have partners, each pair with a weak side
      // compares as it does by position, and the reasons are for these pairs.
      left.settled.clear();
      right.settled.clear();
      if (!left.weak_defaults.empty() || !right.weak_defaults.empty())
        for (const auto &run : *runs) {
          const auto end = run.left + std::min(run.left_size, run.right_size);
          for (auto field = left.fields.lower_bound(static_cast<std::uint32_t>(run.left));
               field != left.fields.end() && std::uint64_t(field->first) + 4 <= end; ++field) {
            detail::task_checkpoint(control);
            const auto at = field->first, there = static_cast<std::uint32_t>(at - run.left + run.right);
            const auto partner = right.fields.find(there);
            if (partner == right.fields.end() || partner->second == field->second)
              continue;
            const auto by_default = [](const Captured &weak, std::uint32_t weak_at, const std::string &plain,
                                       const std::set<std::uint32_t> &plain_linked, std::uint32_t plain_at) {
              const auto found = weak.weak_defaults.find(weak_at);
              return found != weak.weak_defaults.end() && found->second == plain && plain_linked.contains(plain_at);
            };
            const bool left_settled = by_default(left, at, partner->second, right_linked, there),
                       right_settled = by_default(right, there, field->second, left_linked, at);
            if (left_settled)
              left.settled.insert(at);
            if (right_settled)
              right.settled.insert(there);
            for (unsigned n = 0; n < 4; ++n)
              if (left_settled || right_settled)
                right_symbols[there + n] = left_symbols[at + n];
              else if (right_symbols[there + n] == left_symbols[at + n])
                right_symbols[there + n] ^= 0x100u;
          }
        }
      const auto no_mask = [](std::uint64_t, unsigned) { return false; };
      const auto next_field = [](const Captured &input, std::uint64_t from) {
        const auto next = input.fields.lower_bound(static_cast<std::uint32_t>(from));
        return next == input.fields.end() ? std::numeric_limits<std::uint64_t>::max() : std::uint64_t(next->first);
      };
      const auto add_rows = [&](std::optional<std::uint64_t> left_at, std::optional<std::uint64_t> right_at, std::uint64_t size) {
        std::uint64_t done = 0;
        while (done < size) {
          detail::task_checkpoint(control);
          const auto l = left_at ? std::optional(*left_at + done) : std::nullopt, r = right_at ? std::optional(*right_at + done) : std::nullopt;
          const auto remaining = size - done;
          auto step = std::min<std::uint64_t>(16, remaining);
          if (options.mode == DataViewMode::Words) {
            const auto inside = [&](const Captured &input, std::optional<std::uint64_t> at) -> std::uint64_t {
              if (!at)
                return 0;
              const auto *own = own_field(input, *at);
              return own ? std::uint64_t(own->first) + 4 - *at : 0;
            };
            if (const auto held = std::max(inside(left, l), inside(right, r)))
              step = std::min(held, remaining);
            else {
              auto stop = remaining;
              if (l)
                stop = std::min(stop, next_field(left, *l) - *l);
              if (r)
                stop = std::min(stop, next_field(right, *r) - *r);
              const auto base = l ? *l : *r;
              step = chunk(base, base + stop, options.word_size);
            }
          }
          ++out.row_count;
          if (out.rows.size() < options.row_limit) {
            budget.charge(sizeof(Row) * 2);
            Row row;
            bool any_difference = false;
            for (unsigned side = 0; side < 2; ++side) {
              const auto position = side ? r : l;
              if (!position)
                continue;
              const auto &input = side ? right : left;
              const auto &padding = side ? right_padding : left_padding;
              const auto &own = side ? right_symbols : left_symbols;
              const auto &other = side ? left_symbols : right_symbols;
              const auto other_position = side ? l : r;
              const auto byte_differs = [&](std::uint64_t pos) {
                if (!other_position)
                  return true;
                const auto there = pos - *position + *other_position;
                return pos >= own.size() || there >= other.size() || own[static_cast<std::size_t>(pos)] != other[static_cast<std::size_t>(there)];
              };
              Line line;
              line.kind = Line::Kind::Data;
              line.offset = static_cast<std::uint32_t>(*position);
              line.length = static_cast<std::uint8_t>(step);
              if (options.mode == DataViewMode::Hex)
                hex_line(line, input, padding, *position, byte_differs, no_mask);
              else if (has_own_field(input, *position, static_cast<unsigned>(step)))
                field_line(line, input, padding, *position, byte_differs, no_mask);
              else
                word_line(line, input, padding, *position, static_cast<unsigned>(step), byte_differs, no_mask);
              any_difference = any_difference || own_range_differs(byte_differs, *position, static_cast<unsigned>(step));
              (side ? row.base : row.target) = std::move(line);
            }
            row.change = !r ? Change::TargetOnly : !l ? Change::BaseOnly : any_difference ? Change::Arguments : Change::Equal;
            out.rows.push_back(std::move(row));
          }
          done += step;
        }
      };
      for (const auto &run : *runs) {
        const auto common = std::min(run.left_size, run.right_size);
        add_rows(run.left, run.right, common);
        if (run.left_size > common)
          add_rows(run.left + common, std::nullopt, run.left_size - common);
        if (run.right_size > common)
          add_rows(std::nullopt, run.right + common, run.right_size - common);
      }
      out.annotations.push_back("Rows are realigned around " + std::to_string(one_sided) +
                                " bytes on one side only. Scores still compare by position, so they count every byte after an "
                                "insertion as different.");
      if (!out.rows_complete())
        out.annotations.push_back("Showing " + std::to_string(out.rows.size()) + "/" + std::to_string(out.row_count) +
                                  " data rows; scores use the selected comparison policy regardless of this view.");
      detail::task_progress(control, "data-view", static_cast<std::size_t>(extent), extent);
      return out;
    }
  }
  std::uint64_t at = 0;
  while (at < extent && out.rows.size() < options.row_limit) {
    detail::task_checkpoint(control);
    unsigned size =
        static_cast<unsigned>(std::min<std::uint64_t>(16, extent - at));
    if (options.mode == DataViewMode::Words) {
      const auto *span = span_at(at);
      const auto next =
          std::ranges::lower_bound(fields, at, {}, &DataFieldOutcome::offset);
      size = span ? static_cast<unsigned>(span->size)
                  : chunk(at, next == fields.end() ? extent : next->offset,
                          options.word_size);
    }
    if (options.mode == DataViewMode::Typed) {
      const auto next = std::ranges::upper_bound(typed_boundaries, at);
      if (next != typed_boundaries.end())
        size = static_cast<unsigned>(std::min<std::uint64_t>(size, *next - at));
    }
    budget.charge(sizeof(Row) * 2);
    Row row;
    const bool any_difference = span_differs(at, size);
    row.change = at >= left.size    ? Change::BaseOnly
                 : at >= right.size ? Change::TargetOnly
                 : any_difference   ? Change::Arguments
                                    : Change::Equal;
    if (masked) {
      row.masked_change =
          span_effective_differs(at, size) ? row.change : Change::Equal;
      row.target_masked_bytes =
          static_cast<std::uint16_t>(left_masks.count(at, size));
      row.base_masked_bytes =
          static_cast<std::uint16_t>(right_masks.count(at, size));
    }
    const auto suppressed = [&](std::uint64_t offset, unsigned length) {
      return masked && span_differs(offset, length) &&
             !span_effective_differs(offset, length);
    };
    for (unsigned side = 0; side < 2; ++side) {
      const auto &input = side ? right : left;
      if (at >= input.size)
        continue;
      Line line;
      line.kind = Line::Kind::Data;
      line.offset = static_cast<std::uint32_t>(at);
      line.length = static_cast<std::uint8_t>(
          std::min<std::uint64_t>(size, input.size - at));
      const auto &padding = side ? right_padding : left_padding;
      const auto chip_here = [&](const auto &field, bool continuation) {
        chip(line, input, field, continuation, differs, suppressed);
      };
      if (options.mode == DataViewMode::Hex || options.mode == DataViewMode::Typed) {
        if (options.mode == DataViewMode::Typed)
          for (const auto& label : labels)
            if (label.start < at + line.length && at < label.end) {
              token(line, "[" + label.text);
              if (at == label.start && label.values[side]) {
                token(line, " = ");
                token(line, *label.values[side], TokenKind::Number,
                      label.values[0] && label.values[1] && label.values[0] != label.values[1],
                      suppressed(label.start, label.value_size));
              }
              token(line, "] ");
            }

        hex_line(line, input, padding, at, differs, suppressed);
      } else if (options.mode == DataViewMode::Words) {
        if (has_own_field(input, at, line.length))
          field_line(line, input, padding, at, differs, suppressed);
        else
          word_line(line, input, padding, at, size, differs, suppressed);
      } else {
        auto &cursor = cursors[side];
        if (cursor > at) {
          if (const auto *field = own_field(input, at))
            chip_here(*field, true);
          else
            token(line, "<continued> ");
        } else
          cursor = at;
        token(line, "\"");
        Decoder decoder{input, options.encoding};
        while (cursor < at + line.length) {
          if (const auto *field = own_field(input, cursor)) {
            token(line, "\"");
            chip_here(*field, cursor > field->first);
            token(line, " \"");
            cursor = std::uint64_t(field->first) + 4;
            continue;
          }
          if (cursor >= input.bytes.size()) {
            token(line, "<unbacked>", TokenKind::String, true,
                  suppressed(cursor, 1));
            ++cursor;
            continue;
          }
          const auto next =
              input.fields.lower_bound(static_cast<std::uint32_t>(cursor));
          const auto bound = std::min<std::size_t>(
              input.bytes.size(),
              next == input.fields.end() ? input.bytes.size() : next->first);
          auto value = decoder.decode(static_cast<std::size_t>(cursor), bound);
          invalid_sequences += value.invalid;
          token(line, std::move(value.text),
                (side ? right_padding : left_padding)
                            .count(cursor, value.bytes) == value.bytes
                    ? TokenKind::Padding
                    : TokenKind::String,
                span_differs(cursor, value.bytes),
                suppressed(cursor, value.bytes));
          cursor += value.bytes;
        }
        token(line, "\"");
      }
      if (side)
        row.base = std::move(line);
      else
        row.target = std::move(line);
    }
    const auto first =
        std::ranges::upper_bound(fields, at, {}, &DataFieldOutcome::offset);
    auto it = first == fields.begin() ? first : std::prev(first);
    for (; it != fields.end() && it->offset < at + size; ++it) {
      if (std::uint64_t(it->offset) + 4 > at && !it->equal && it->code_equal) {
        // A field read from the original's bytes is not a mapping reference that differs: the mapping has none.
        const auto cause = left.observed.contains(it->offset)
                               ? "+0x" + hex(it->offset) + ": " + std::string(observed_cause)
                               : "Confirmed mapping cause at +0x" + hex(it->offset);
        row.causes.push_back(cause);
        if (masked && span_effective_differs(it->offset, 4))
          row.masked_causes.push_back(cause);
      }
    }
    if (at <= repeated_base_flag_offset && at + size > repeated_base_flag_offset && !result.repeated_base_flag_note.empty())
      row.note = result.repeated_base_flag_note;
    for (unsigned side = 0; side < 2; ++side) {
      auto &line = side ? row.base : row.target;
      const auto &padding = side ? right_padding : left_padding;
      if (line && padding.count(line->offset, line->length) == line->length)
        for (auto &part : line->tokens)
          if (part.kind != TokenKind::Address && part.kind != TokenKind::Text)
            part.kind = TokenKind::Padding;
    }
    out.rows.push_back(std::move(row));
    at += size;
    if ((out.rows.size() & 255) == 0)
      detail::task_progress(control, "data-view", static_cast<std::size_t>(at),
                            extent);
  }
  if (!out.rows_complete())
    out.annotations.push_back("Showing " + std::to_string(out.rows.size()) +
                              "/" + std::to_string(out.row_count) +
                              " data rows; scores use the selected "
                              "comparison policy regardless of this view.");
  if (options.mode == DataViewMode::Strings) {
    out.annotations.push_back(
        "Strings are decoded at their byte offsets. NULs do not end "
        "the range. Continuation markers show where each row ends.");
    if (invalid_sequences)
      out.annotations.push_back(std::to_string(invalid_sequences) +
                                " invalid encoding sequences escaped in the "
                                "shown prefix (both sides).");
  }
  detail::task_progress(control, "data-view", static_cast<std::size_t>(at),
                        extent);
  return out;
}
namespace {
constexpr std::array<std::string_view, 4> mode_names{"hex", "words", "strings", "typed"};
constexpr std::array<std::string_view, 4> encoding_names{"ascii", "windows-1252", "shift-jis", "utf-16le"};
} // namespace
std::string_view data_view_mode_name(DataViewMode mode) noexcept { return mode_names[static_cast<std::size_t>(mode)]; }
std::optional<DataViewMode> data_view_mode(std::string_view name) noexcept
{
    for (std::size_t i = 0; i < mode_names.size(); ++i)
        if (mode_names[i] == name) return static_cast<DataViewMode>(i);
    return std::nullopt;
}
std::string_view string_encoding_name(StringEncoding encoding) noexcept
{
    return encoding_names[static_cast<std::size_t>(encoding)];
}
std::optional<StringEncoding> string_encoding(std::string_view name) noexcept
{
    for (std::size_t i = 0; i < encoding_names.size(); ++i)
        if (encoding_names[i] == name) return static_cast<StringEncoding>(i);
    return std::nullopt;
}
} // namespace diffzilla::diff
