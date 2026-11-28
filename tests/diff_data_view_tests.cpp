#include "diffzilla/diff_data_view.hpp"
#include "test_case.hpp"
#include <algorithm>
#include <iostream>
#include <random>
namespace {
using namespace diffzilla;
namespace d = diffzilla::diff;
void require(bool value, const char *message) { diffzilla::test::need(value, message); }
d::SymbolInput data(std::initializer_list<unsigned> bytes) {
  d::SymbolInput out;
  out.storage = d::Storage::Data;
  out.extent_source = d::ExtentSource::Mapping;
  for (auto b : bytes)
    out.bytes.push_back(std::byte(b));
  out.size = out.bytes.size();
  return out;
}
std::string text(const d::DataView &view, bool base = false) {
  std::string out;
  for (const auto &row : view.rows) {
    const auto &line = base ? row.base : row.target;
    if (line)
      for (const auto &token : line->tokens)
        out += token.text;
    out += '\n';
  }
  return out;
}
template <class F> void refused(F f) {
  bool ok = false;
  try {
    f();
  } catch (const ValidationError &) {
    ok = true;
  }
  require(ok, "Invalid data view admitted");
}
void field_lines_and_overlaps() {
  d::Reference first, second;
  first.offset = 0;
  first.target_name = "?first@@YAXXZ";
  first.addend = 16;
  second.offset = 4;
  second.target_name = "second";
  auto a = data({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0x3f, 'A', 'B', 0, 0});
  a.references = {first, second};
  auto b = a;
  b.references[1].target_name = "other";
  auto r = d::compare(a, b);
  d::DataViewOptions options;
  options.mode = d::DataViewMode::Words;
  auto v = d::render_data_view(a, b, r, options);
  require(v.rows.size() == 4 && text(v) ==
              "dd ?? ?? ?? ??  ?first@@YAXXZ + 0x10\n"
              "dd ?? ?? ?? ??  second\n"
              "dd 0x3F800000  |...?|\n"
              "dd 0x00004241  |AB..|\n",
          "A field reads as one line beside its target, and plain bytes as a value and text");
  require(v.rows[0].change == d::Change::Equal && v.rows[1].change != d::Change::Equal,
          "Only the field that differs is marked");
  const auto &slot = v.rows[1].target->tokens;
  require(std::ranges::all_of(slot, [](const auto &part) { return part.field == 4u || part.text == "dd " || part.text == "  " || part.text == " "; }),
          "A field's tokens lost which field they show");
  // Left alone, data with fields opens as Words and other data as Hex; a choice stands.
  options = {};
  options.prefer_fields = true;
  v = d::render_data_view(a, b, r, options);
  require(v.mode == d::DataViewMode::Words && text(v).starts_with("dd ?? "), "Data with fields did not prefer Words");
  options.mode = d::DataViewMode::Strings;
  require(d::render_data_view(a, b, r, options).mode == d::DataViewMode::Strings, "A chosen mode was overridden");
  auto plain = data({1, 2, 3, 4});
  auto same = d::compare(plain, plain);
  options = {};
  options.prefer_fields = true;
  require(d::render_data_view(plain, plain, same, options).mode == d::DataViewMode::Hex, "Plain data left Hex");
  // Fields that overlap across the sides differ, and read as one merged line.
  auto left = data({1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16});
  auto right = left;
  d::Reference at_eight, at_ten;
  at_eight.offset = 8;
  at_eight.target_name = "left_target";
  at_ten.offset = 10;
  at_ten.target_name = "right_target";
  left.references = {at_eight};
  right.references = {at_ten};
  r = d::compare(left, right);
  require(r.data_fields.size() == 2 && !r.data_fields[0].equal && !r.data_fields[1].equal && !r.data_fields[0].code_equal &&
              r.data_statistics->missing_target_fields + r.data_statistics->missing_base_fields == 2,
          "Overlapping fields were not reported as differing fields");
  require(r.equal_bytes == 10 && r.data_statistics->relocation_bytes == 6, "Overlapping fields lost byte accounting");
  options = {};
  options.mode = d::DataViewMode::Words;
  v = d::render_data_view(left, right, r, options);
  require(v.rows_complete() && v.rows.size() == 4 && v.rows[2].target->offset == 8 && v.rows[2].target->length == 6 &&
              v.rows[2].change == d::Change::Arguments,
          "Overlapping fields did not make one line");
  require(text(v).find("db ?? ?? ?? ?? 0D 0E  left_target") != std::string::npos &&
              text(v, true).find("db 09 0A ?? ?? ?? ??  right_target") != std::string::npos,
          "A merged line lost either side's field");
  for (auto mode : {d::DataViewMode::Hex, d::DataViewMode::Strings, d::DataViewMode::Typed}) {
    options.mode = mode;
    require(text(d::render_data_view(left, right, r, options)).find("left_target") != std::string::npos, "Another view refused overlapping fields");
  }
}
void realigned_rows() {
  // A vtable with one slot added: by position, every slot after it differs.
  const auto table = [](std::vector<std::string> names) {
    auto input = data({});
    input.bytes.resize(names.size() * 4 + 8);
    input.bytes[names.size() * 4] = std::byte{0x41};
    input.size = input.bytes.size();
    for (std::size_t n = 0; n < names.size(); ++n) {
      d::Reference slot;
      slot.offset = static_cast<std::uint32_t>(n * 4);
      slot.target_name = names[n];
      input.references.push_back(slot);
    }
    return input;
  };
  const auto a = table({"one", "two", "three", "four"}), b = table({"one", "new", "two", "three", "four"});
  const auto r = d::compare(a, b);
  const auto before = r.strict_percent;
  d::DataViewOptions options;
  options.mode = d::DataViewMode::Words;
  auto positional = d::render_data_view(a, b, r, options);
  require(std::ranges::count_if(positional.rows, [](const auto &row) { return row.change != d::Change::Equal; }) > 1,
          "The fixture should differ on every row after the insertion by position");
  options.realign = true;
  auto v = d::render_data_view(a, b, r, options);
  require(v.realigned_bytes == 4 && std::ranges::count_if(v.rows, [](const auto &row) { return row.change != d::Change::Equal; }) == 1,
          "Realigned rows should mark only the inserted slot");
  require(v.rows[1].change == d::Change::BaseOnly && !v.rows[1].target && v.rows[1].base->offset == 4, "The inserted row is one-sided");
  require(v.rows[2].target->offset == 4 && v.rows[2].base->offset == 8, "Paired rows keep each side's own offset");
  require(v.annotations.back().find("compare by position") != std::string::npos && r.strict_percent == before,
          "Realigning has to say scores stay positional");
  // With no gain over position, the rows stay positional.
  auto changed = data({1, 2, 3, 4, 5, 6, 7, 8}), other = changed;
  other.bytes[3] = std::byte{9};
  const auto small = d::compare(changed, other);
  options = {};
  options.realign = true;
  const auto kept = d::render_data_view(changed, other, small, options);
  require(kept.realigned_bytes == 0 && kept.rows.size() == 1, "Realigned without an insertion");
  // Hex realigns too, and masks keep their positional meaning.
  options.mode = d::DataViewMode::Hex;
  auto text_a = data({}), text_b = data({});
  const std::string words = "abcdefghijklmnopqrstuvwxyz0123456789";
  for (const auto c : words) text_a.bytes.push_back(static_cast<std::byte>(c));
  text_b.bytes = text_a.bytes;
  text_b.bytes.insert(text_b.bytes.begin() + 8, {std::byte{'X'}, std::byte{'Y'}});
  text_a.size = text_a.bytes.size();
  text_b.size = text_b.bytes.size();
  const auto shifted = d::compare(text_a, text_b);
  v = d::render_data_view(text_a, text_b, shifted, options);
  require(v.realigned_bytes == 2 && v.rows_complete(), "Hex data with an insertion should realign");
  d::CompareOptions masked;
  masked.target_masks = {{0, 1}};
  const auto with_mask = d::compare(text_a, text_b, masked);
  require(d::render_data_view(text_a, text_b, with_mask, options).realigned_bytes == 0, "Masks keep rows positional");
  options.row_limit = 1;
  v = d::render_data_view(text_a, text_b, shifted, options);
  require(v.rows.size() == 1 && v.row_count > 1 && !v.rows_complete(), "A realigned view ignored its row limit");
}
void masked_views() {
  auto a = data({65, 0, 66, 0, 67, 0}), b = a;
  b.bytes[0] = std::byte{90};
  b.bytes[4] = std::byte{68};
  d::CompareOptions compare;
  compare.row_limit = 0;
  compare.target_masks = {{0, 1}};
  auto r = d::compare(a, b, compare);
  require(r.rows.empty() && r.masked && r.masked->strict_percent < 100,
          "Masked view fixture lost effective difference");
  for (auto mode : {d::DataViewMode::Hex, d::DataViewMode::Words,
                    d::DataViewMode::Strings}) {
    d::DataViewOptions options;
    options.mode = mode;
    options.encoding = d::StringEncoding::Utf16Le;
    auto view = d::render_data_view(a, b, r, options);
    require(view.rows[0].target_masked_bytes == 1 &&
                view.rows[0].base_masked_bytes == 0,
            "Projection lost own-side masks");
    require(std::ranges::any_of(view.rows,
                                [](const auto &row) {
                                  return row.masked_change != d::Change::Equal;
                                }),
            "Projection hid remaining difference");
    require(std::ranges::any_of(
                view.rows[0].target->tokens,
                [](const auto &t) { return t.differs && t.masked; }),
            "Projection lost suppressed token finding");
    compare.base_masks = {{4, 1}};
    auto full = d::compare(a, b, compare);
    const auto covered = d::render_data_view(a, b, full, options);
    require(std::ranges::all_of(covered.rows,
                                [](const auto &row) {
                                  return row.masked_change == d::Change::Equal;
                                }),
            "Fully covered changes remain effective differences");
    require(text(view) == text(covered) &&
                full.strict_percent == r.strict_percent,
            "Masks changed rendered bytes or raw scores");
    options.row_limit = 0;
    const auto empty = d::render_data_view(a, b, full, options);
    require(empty.rows.empty() && empty.row_count == covered.row_count,
            "Masked geometry depends on retained rows");
    compare.base_masks.clear();
  }
  d::Reference ref;
  ref.offset = 1;
  ref.target_name = "left";
  a.references = {ref};
  b = a;
  b.references[0].target_name = "right";
  compare.target_masks = {{1, 3}};
  r = d::compare(a, b, compare);
  d::DataViewOptions options;
  options.mode = d::DataViewMode::Words;
  auto view = d::render_data_view(a, b, r, options);
  require(view.rows[1].change != d::Change::Equal &&
              view.rows[1].masked_change != d::Change::Equal,
          "Partial field exclusion hid symbolic identity");
  compare.target_masks = {{1, 4}};
  r = d::compare(a, b, compare);
  view = d::render_data_view(a, b, r, options);
  require(view.rows[1].change != d::Change::Equal &&
              view.rows[1].masked_change == d::Change::Equal,
          "Complete field exclusion lost raw finding");
  auto invalid = r;
  invalid.masked->target_masks = {{1, 5}};
  refused([&] { d::render_data_view(a, b, invalid); });
  invalid = r;
  invalid.masked->target_excluded.clear();
  refused([&] { d::render_data_view(a, b, invalid); });
  invalid = r;
  invalid.masked->target_masks = {{a.size, 1}};
  refused([&] { d::render_data_view(a, b, invalid); });
  NativeTaskControl control;
  bool cleared = false;
  const auto expected = text(view);
  control.progress = [&](const auto &) {
    if (!cleared) {
      a = {};
      b = {};
      r = {};
      cleared = true;
    }
  };
  const auto sealed = d::render_data_view(a, b, r, options, &control);
  require(text(sealed) == expected,
          "Callback mutation changed captured mask presentation");
}
void padding_views() {
  auto a = data({65, 0, 66, 0, 67, 0, 68, 0, 69, 0, 70, 0, 71}), b = a;
  a.bytes.resize(49);
  a.size = a.bytes.size();
  a.extent_source = d::ExtentSource::Inferred;
  d::CompareOptions compare;
  compare.target_masks = {{13, 36}};
  auto r = d::compare(a, b, compare);
  require(r.policy && d::strict_score(r) == 100 && !r.extent_confirmed,
          "Padding view fixture lost logical score or extent uncertainty");
  for (auto mode : {d::DataViewMode::Hex, d::DataViewMode::Words,
                    d::DataViewMode::Strings}) {
    d::DataViewOptions options;
    options.mode = mode;
    auto hidden = d::render_data_view(a, b, r, options);
    require(hidden.rows_complete() && !hidden.rows.empty(),
            "Logical padding view lost rows");
    for (const auto &row : hidden.rows)
      if (row.target)
        require(row.target->offset + row.target->length <= 13,
                "Hidden padding remains in data view");
    options.show_padding = true;
    auto shown = d::render_data_view(a, b, r, options);
    require(shown.row_count > hidden.row_count &&
                shown.rows.back().target->offset +
                        shown.rows.back().target->length ==
                    49,
            "Physical padding view lost captured suffix");
    require(std::ranges::any_of(
                shown.rows,
                [](const auto &row) {
                  return row.target &&
                         std::ranges::any_of(
                             row.target->tokens, [](const auto &token) {
                               return token.kind == d::TokenKind::Padding;
                             });
                }),
            "Physical padding is not marked for dim rendering");
    require(a.size == 49 && b.size == 13 && d::strict_score(r) == 100 &&
                !r.extent_confirmed,
            "View changed comparison or original geometry");
    options.row_limit = 0;
    const auto empty = d::render_data_view(a, b, r, options);
    require(empty.rows.empty() && empty.row_count == shown.row_count,
            "Physical row geometry depends on retained prefix");
  }
  auto forged = std::make_shared<d::Result>(*r.policy);
  forged->padding_target_excluded = {{1, 3}};
  auto invalid = r;
  invalid.policy = forged;
  refused([&] { d::render_data_view(a, b, invalid); });
  forged = std::make_shared<d::Result>(*r.policy);
  forged->padding_target_excluded = {{12, 37}};
  invalid = r;
  invalid.policy = forged;
  d::Reference ref;
  ref.offset = 10;
  ref.target_name = "field";
  a.references = {ref};
  auto with_field = d::compare(a, b);
  with_field.policy = forged;
  refused([&] { d::render_data_view(a, b, with_field); });
  a.references.clear();
  d::DataViewOptions options;
  options.show_padding = true;
  const auto expected = text(d::render_data_view(a, b, r, options));
  NativeTaskControl control;
  bool cleared = false;
  control.progress = [&](const auto &) {
    if (!cleared) {
      a = {};
      b = {};
      r = {};
      cleared = true;
    }
  };
  const auto sealed = d::render_data_view(a, b, r, options, &control);
  require(text(sealed) == expected,
          "Callback mutation changed captured padding view");
}
void string_encodings_escape_and_recover() {
  auto a = data({65, 0, 66, 0xff, 10, 34, 92}), b = a;
  auto r = d::compare(a, b);
  d::DataViewOptions options;
  options.mode = d::DataViewMode::Strings;
  auto v = d::render_data_view(a, b, r, options);
  require(text(v) == "\"A\\0B\\xFF\\n\\\"\\\\\"\n",
          "ASCII escapes or embedded NUL lost");
  options.encoding = d::StringEncoding::Windows1252;
  a = data({0x80, 0x81, 0xa3});
  r = d::compare(a, a);
  v = d::render_data_view(a, a, r, options);
  require(text(v) == "\"\xE2\x82\xAC\\x81\xC2\xA3\"\n",
          "Windows-1252 mapping differs");
  options.encoding = d::StringEncoding::ShiftJis;
  a = data({0x82, 0xa0, 0xb6, 0x81, 0x30, 0xf0, 0x40});
  r = d::compare(a, a);
  v = d::render_data_view(a, a, r, options);
  require(text(v) == "\"\xE3\x81\x82\xEF\xBD\xB6\\x81"
                     "0\\uE000\"\n",
          "Shift JIS mapping, private-use or invalid recovery differs");
  options.encoding = d::StringEncoding::Utf16Le;
  a = data({0x41, 0, 0, 0, 0x3d, 0xd8, 0, 0xde, 0, 0xdc, 0x42});
  r = d::compare(a, a);
  v = d::render_data_view(a, a, r, options);
  require(text(v) == "\"A\\0\xF0\x9F\x98\x80\\uDC00\\x42\"\n",
          "UTF-16 surrogate, NUL or odd tail lost");
  a = data({});
  a.bytes.assign(15, std::byte{'a'});
  a.bytes.insert(a.bytes.end(),
                 {std::byte{0x82}, std::byte{0xa0}, std::byte{'b'}});
  a.size = a.bytes.size();
  options.encoding = d::StringEncoding::ShiftJis;
  r = d::compare(a, a);
  v = d::render_data_view(a, a, r, options);
  require(v.rows.size() == 2 &&
              text(v).find("<continued> \"b\"") != std::string::npos,
          "Cross-row multibyte character was duplicated or dropped");
}
void symbolic_fields_equal_under_recorded_decisions() {
  auto a = data({});
  a.bytes.assign(21, std::byte{0});
  a.size = a.bytes.size();
  d::Reference ref;
  ref.type = 6;
  ref.target_name = "ptr";
  ref.offset = 15;
  a.references = {ref};
  auto b = a;
  b.bytes[15] = std::byte{0xff};
  d::CompareOptions compare;
  compare.row_limit = 0;
  auto r = d::compare(a, b, compare);
  require(r.rows.empty() && r.data_fields.size() == 1 && r.data_fields[0].equal,
          "Field outcome depends on row retention");
  for (auto mode : {d::DataViewMode::Hex, d::DataViewMode::Words,
                    d::DataViewMode::Strings}) {
    d::DataViewOptions options;
    options.mode = mode;
    auto v = d::render_data_view(a, b, r, options);
    require(std::ranges::all_of(
                v.rows,
                [](const auto &row) { return row.change == d::Change::Equal; }),
            "View re-compared normalized relocation bytes");
    require(text(v).find("ptr") != std::string::npos, "Symbolic field missing");
    if (mode == d::DataViewMode::Hex)
      require(text(v).find("<continued ptr>") != std::string::npos,
              "Hex field continuation lost");
    if (mode == d::DataViewMode::Words)
      require(v.rows[5].target->offset == 15 && v.rows[5].target->length == 4,
              "Unaligned symbolic word split");
  }
}
void references_keep_utf16_alignment() {
  d::Reference ref;
  ref.type = 6;
  ref.target_name = "ptr";
  auto a = data({0x41, 0, 0, 0, 0, 0x42, 0x43, 0});
  ref.offset = 1;
  a.references = {ref};
  auto r = d::compare(a, a);
  d::DataViewOptions options;
  options.mode = d::DataViewMode::Strings;
  options.encoding = d::StringEncoding::Utf16Le;
  auto v = d::render_data_view(a, a, r, options);
  require(text(v) == "\"\\x41\" <ptr> \"\\x42C\"\n",
          "A reference shifted UTF-16 alignment or was decoded as text");
  a = data({});
  a.bytes.assign(21, std::byte{0});
  a.size = a.bytes.size();
  ref.offset = 15;
  a.references = {ref};
  auto b = a;
  r = d::compare(a, b);
  options.encoding = d::StringEncoding::Ascii;
  v = d::render_data_view(a, b, r, options);
  require(text(v).find("<continued ptr>") != std::string::npos,
          "String row lost a continued symbolic field");
}
void rejected_fields_stay_numeric_and_missing_backing_shows() {
  d::Reference ref;
  ref.type = 6;
  ref.target_name = "ptr";
  ref.offset = 15;
  auto a = data({});
  a.bytes.assign(21, std::byte{0});
  a.size = a.bytes.size();
  a.references = {ref};
  a.references[0].state = d::ReferenceState::Rejected;
  auto b = a;
  auto r = d::compare(a, b);
  d::DataViewOptions options;
  auto v = d::render_data_view(a, b, r, options);
  require(text(v).find("ptr") == std::string::npos, "Rejected field promoted");
  a = data({1, 2, 3});
  b = a;
  b.bytes.pop_back();
  r = d::compare(a, b);
  options.mode = d::DataViewMode::Words;
  v = d::render_data_view(a, b, r, options);
  require(text(v, true).find("<unbacked>") != std::string::npos,
          "Missing backing invented a zero");
}
void view_limit_keeps_geometry_and_score() {
  auto a = data({});
  a.bytes.resize(1025);
  a.size = a.bytes.size();
  auto b = a;
  b.bytes.back() = std::byte{1};
  auto r = d::compare(a, b);
  d::DataViewOptions options;
  d::DataView v;
  options.row_limit = 1;
  for (auto mode : {d::DataViewMode::Hex, d::DataViewMode::Words,
                    d::DataViewMode::Strings}) {
    options.mode = mode;
    v = d::render_data_view(a, b, r, options);
    require(v.rows.size() == 1 && !v.rows_complete() && r.strict_percent < 100,
            "View limit changed comparison");
  }
}
void progress_sees_sealed_inputs_and_cancellation_stops() {
  auto a = data({});
  a.bytes.resize(1025);
  a.size = a.bytes.size();
  auto b = a;
  b.bytes.back() = std::byte{1};
  auto r = d::compare(a, b);
  d::DataViewOptions options;
  d::DataView v;
  auto expected = d::render_data_view(a, b, r, options);
  NativeTaskControl control;
  bool cleared = false;
  control.progress = [&](const auto &) {
    if (!cleared) {
      a = {};
      b = {};
      r = {};
      cleared = true;
    }
  };
  v = d::render_data_view(a, b, r, options, &control);
  require(text(v) == text(expected) && v.row_count == expected.row_count,
          "Progress callback changed captured data view");
  std::stop_source stop;
  stop.request_stop();
  control = {};
  control.stop_token = stop.get_token();
  bool cancelled = false;
  try {
    (void)d::render_data_view(a, b, r, {}, &control);
  } catch (const TaskCancelled &) {
    cancelled = true;
  }
  require(cancelled, "Cancellation ignored");
}
void bad_options_and_storage_are_refused() {
  auto a = data({0});
  auto r = d::compare(a, a);
  d::DataViewOptions options;
  options.row_limit = 100001;
  refused([&] { d::render_data_view(a, a, r, options); });
  options = {};
  options.word_size = 3;
  refused([&] { d::render_data_view(a, a, r, options); });
  a.storage = d::Storage::Bss;
  a.bytes.clear();
  r = d::compare(a, a);
  refused([&] { d::render_data_view(a, a, r); });
  a = data({0xc3});
  a.storage = d::Storage::Code;
  r = d::compare(a, a);
  refused([&] { d::render_data_view(a, a, r); });
}
void bad_field_joins_are_refused() {
  d::Reference ref;
  ref.type = 6;
  ref.target_name = "ptr";
  auto a = data({0, 0, 0, 0});
  ref.offset = 0;
  a.references = {ref};
  auto r = d::compare(a, a);
  r.data_fields[0].target_present = false;
  refused([&] { d::render_data_view(a, a, r); });
  r = d::compare(a, a);
  r.data_fields.clear();
  refused([&] { d::render_data_view(a, a, r); });
  r = d::compare(a, a);
  r.data_fields[0].offset = 1;
  refused([&] { d::render_data_view(a, a, r); });
  r = d::compare(a, a);
  r.data_statistics->target_bytes = 3;
  refused([&] { d::render_data_view(a, a, r); });
}
void invisible_controls_escape_and_zero_rows_keep_geometry() {
  auto a = data({0xff, 0xfe, 0x2e, 0x20});
  auto r = d::compare(a, a);
  d::DataViewOptions options;
  options.mode = d::DataViewMode::Strings;
  options.encoding = d::StringEncoding::Utf16Le;
  auto v = d::render_data_view(a, a, r, options);
  require(text(v) == "\"\\uFEFF\\u202E\"\n",
          "Invisible Unicode control was displayed without an escape");
  for (auto mode : {d::DataViewMode::Hex, d::DataViewMode::Words,
                    d::DataViewMode::Strings}) {
    options.mode = mode;
    options.row_limit = 0;
    v = d::render_data_view(a, a, r, options);
    require(v.rows.empty() && v.row_count > 0 && !v.rows_complete(),
            "Zero-row view lost full geometry");
  }
}
void progress_stop_midway_and_oversized_view_are_refused() {
  auto a = data({0xff, 0xfe, 0x2e, 0x20});
  auto r = d::compare(a, a);
  d::DataViewOptions options;
  NativeTaskControl control;
  bool cancelled = false;
  std::stop_source midway;
  control = {};
  control.stop_token = midway.get_token();
  control.progress = [&](const auto &) { midway.request_stop(); };
  try {
    d::render_data_view(a, a, r, options, &control);
  } catch (const TaskCancelled &) {
    cancelled = true;
  }
  require(cancelled,
          "Data view progress cancellation returned a partial success");
  a.size = 64 * 1024 * 1024 + 1;
  r.data_statistics->target_bytes = a.size;
  refused([&] { d::render_data_view(a, a, r); });
}
void word_rows_follow_an_independent_oracle() {
  d::Reference ref;
  ref.type = 6;
  ref.target_name = "ptr";
  d::SymbolInput a;
  d::Result r;
  d::DataViewOptions options;
  d::DataView v;
  for (unsigned size = 0; size < 80; ++size)
    for (unsigned width : {1u, 2u, 4u})
      for (unsigned offset = 0; offset <= size; ++offset) {
        a = data({});
        a.bytes.resize(size);
        a.size = size;
        if (offset + 4 <= size) {
          ref.offset = offset;
          ref.state = d::ReferenceState::Accepted;
          a.references = {ref};
        }
        r = d::compare(a, a);
        options = {};
        options.mode = d::DataViewMode::Words;
        options.word_size = static_cast<std::uint8_t>(width);
        v = d::render_data_view(a, a, r, options);
        std::size_t count = 0, pos = 0;
        while (pos < size) {
          unsigned n = 1;
          if (offset + 4 <= size && pos == offset)
            n = 4;
          else {
            const auto end = offset + 4 <= size && pos < offset ? offset : size;
            if (width >= 4 && pos % 4 == 0 && end - pos >= 4)
              n = 4;
            else if (width >= 2 && pos % 2 == 0 && end - pos >= 2)
              n = 2;
          }
          require(v.rows[count].target->offset == pos &&
                      v.rows[count].target->length == n,
                  "Word row differs from independent oracle");
          pos += n;
          ++count;
        }
        require(v.row_count == count && v.rows_complete(),
                "Word row total differs from oracle");
      }
}

void typed_views() {
  auto a = data({65, 1, 2, 3, 4, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0}), b = a;
  d::DebugDataType type;
  type.type_name = "Record";
  type.size = 16;
  type.aggregate = true;
  type.layout_complete = true;
  type.fields.push_back({"tag", "char", 0, 1, {}, {}});
  type.fields.push_back({"count", "int", 4, 4, {}, {}});
  type.fields.push_back({"flags", "unsigned int", 8, 4, std::uint8_t{5}, std::uint8_t{3}});
  b.debug_type = type;
  a.bytes[2] =
      std::byte{9}; // A presumed struct hole is still a real difference.
  auto result = d::compare(a, b);
  const auto score = result.strict_percent;
  require(score < 100, "Padding hypothesis changed the score");
  d::DataViewOptions options;
  options.mode = d::DataViewMode::Typed;
  auto view = d::render_data_view(a, b, result, options);
  require(text(view).find("count: int @+04") != std::string::npos,
          "Typed labels missing on target");
  require(text(view, true).find("bits 5:3") != std::string::npos,
          "Bitfield label missing");
  require(text(view).find("probable padding") != std::string::npos,
          "Layout gaps not labelled");
  require(result.strict_percent == score &&
              std::ranges::any_of(
                  view.rows,
                  [](const auto &r) { return r.change != d::Change::Equal; }),
          "Typed view concealed a difference");
  unsigned covered = 0;
  for (const auto &row : view.rows) {
    require(row.target && row.base && row.target->offset == covered &&
                row.base->offset == covered,
            "Typed view lost positional coverage");
    covered += row.target->length;
  }
  require(covered == 16 && view.row_count == 5,
          "Typed view trimmed bytes or missed field boundaries");
  options.show_padding = true;
  require(text(d::render_data_view(a, b, result, options))
                  .find("probable padding") != std::string::npos,
          "View toggle hid hypothesis");
  b.debug_type->layout_complete = false;
  b.debug_type->layout_diagnostic = "unknown member";
  require(text(d::render_data_view(a, b, result, options))
                  .find("probable padding") == std::string::npos,
          "Partial layout invented holes");
  b.debug_type.reset();
  const auto raw = d::render_data_view(a, b, result, options);
  require(!raw.annotations.empty() &&
              raw.annotations[0].find("Your object has no CodeView type") !=
                  std::string::npos,
          "Missing type not explained");
  b.debug_type = d::DebugDataType{};
  b.debug_type->type_index = 0x1000;
  const auto unresolved = d::render_data_view(a, b, result, options);
  require(text(unresolved) == text(raw) && !unresolved.annotations.empty() &&
              unresolved.annotations[0].find("Your object has no resolved CodeView layout") != std::string::npos,
          "Unresolved type index pretended to describe a layout");
  b.debug_type->fields.push_back({"unknown", "int", 0, 4});
  refused([&] { d::render_data_view(a, b, result, options); });
  b.debug_type->fields.clear();
  b.debug_type->type_name.assign(4097, 'x');
  refused([&] { d::render_data_view(a, b, result, options); });
  b.debug_type = type;
  b.debug_type->fields[0].name = "bad\nfield";
  require(
      text(d::render_data_view(a, b, result, options)).find("bad\\x0Afield") !=
          std::string::npos,
      "Type name controls not escaped");
  b.debug_type->fields[0].size = 17;
  refused([&] { d::render_data_view(a, b, result, options); });
  b.debug_type = type;
  b.debug_type->nested_layout_complete = true;
  b.debug_type->nested_fields.push_back({"count.inner", "char", 5, 1});
  const auto nested = d::render_data_view(a, b, result, options);
  require(text(nested).find("count.inner: char @+05") != std::string::npos &&
              text(nested, true).find("count.inner: char @+05") != std::string::npos,
          "Nested labels did not reach both raw-byte views");
  covered = 0;
  for (const auto& row : nested.rows) {
    require(row.target->offset == covered && row.base->offset == covered, "Nested view lost positional coverage");
    covered += row.target->length;
  }
  require(covered == 16 && result.strict_percent == score,
          "Nested interpretation changed comparison or trimmed raw bytes");
  b.debug_type->nested_layout_complete = false;
  b.debug_type->nested_layout_diagnostic = "cyclic member";
  require(d::render_data_view(a, b, result, options).annotations.back().find("Nested layout partial") !=
              std::string::npos,
          "Nested interpretation refusal was not explained");
  b.debug_type->nested_fields[0].offset = 16;
  refused([&] { d::render_data_view(a, b, result, options); });
  b.debug_type = type;
  b.debug_type->nested_fields.resize(4097);
  refused([&] { d::render_data_view(a, b, result, options); });
  b.debug_type = type;
  b.debug_type->nested_fields.push_back({"count.inner", "char", 5, 1});
  const auto expected_nested = d::render_data_view(a, b, result, options);
  NativeTaskControl control;
  control.progress = [&](const auto&) {
    a = {};
    b = {};
    result = {};
  };
  const auto captured_nested = d::render_data_view(a, b, result, options, &control);
  require(text(captured_nested) == text(expected_nested) && captured_nested.row_count == expected_nested.row_count &&
              captured_nested.annotations == expected_nested.annotations,
          "Progress callback changed captured nested type interpretation");
}

void scalar_views()
{
  using K = d::DebugValueKind;
  d::DataViewOptions options;
  options.mode = d::DataViewMode::Typed;
  auto a = data({0, 0, 0xa0, 0x3f}), b = a;
  d::DebugDataType type;
  type.size = 4;
  type.type_name = "float";
  type.value_kind = K::Float32;
  b.debug_type = type;
  auto result = d::compare(a, b);
  auto view = d::render_data_view(a, b, result, options);
  require(text(view).find("= 1.25") != std::string::npos && text(view, true).find("= 1.25") != std::string::npos,
          "Root scalar values were not interpreted on both sides");
  {
    // A ten-byte long double (x87 1.25) is interpreted too.
    auto wide_a = data({0, 0, 0, 0, 0, 0, 0, 0xa0, 0xff, 0x3f}), wide_b = wide_a;
    d::DebugDataType wide;
    wide.size = 10;
    wide.type_name = "long double";
    wide.value_kind = K::Float80;
    wide_b.debug_type = wide;
    const auto compared = d::compare(wide_a, wide_b);
    require(text(d::render_data_view(wide_a, wide_b, compared, options)).find("= 1.25") != std::string::npos,
            "A long double was not interpreted");
  }
  {
    // An enum value shows its enumerator; an unnamed value stays a number.
    auto named_a = data({2, 0, 0, 0}), named_b = named_a;
    d::DebugDataType color;
    color.size = 4;
    color.type_name = "Color";
    color.value_kind = K::SignedInteger;
    color.enumerators = {{0, "Red"}, {2, "Green"}, {2, "Verde"}};
    named_b.debug_type = color;
    auto compared = d::compare(named_a, named_b);
    require(text(d::render_data_view(named_a, named_b, compared, options)).find("= 2 (Green|Verde)") != std::string::npos,
            "An enum value did not name its enumerators");
    named_a = data({5, 0, 0, 0});
    named_b.bytes = named_a.bytes;
    compared = d::compare(named_a, named_b);
    const auto unnamed = text(d::render_data_view(named_a, named_b, compared, options));
    require(unnamed.find("= 5") != std::string::npos && unnamed.find("= 5 (") == std::string::npos,
            "An unnamed enum value was given a name");
  }
  b.debug_type->value_kind = K::UnsignedInteger;
  view = d::render_data_view(a, b, result, options);
  require(text(view).find("= 1067450368") != std::string::npos && text(view).find("= 1.25") == std::string::npos,
          "A display name selected numeric semantics");
  b.debug_type->value_kind = K::Unknown;
  require(text(d::render_data_view(a, b, result, options)).find(" = ") == std::string::npos,
          "Unknown type guessed a numeric interpretation");
  b.debug_type = type;
  a.bytes.resize(2);
  result = d::compare(a, b);
  view = d::render_data_view(a, b, result, options);
  require(text(view).find(" = ") == std::string::npos && text(view, true).find("= 1.25") != std::string::npos,
          "Short backing became a full numeric value");
  require(std::ranges::any_of(view.rows.at(0).base->tokens,
                              [](const auto& token) { return token.text == "1.25" && !token.differs; }),
          "An unavailable opposite value was presented as a proven numeric mismatch");
  a = b;
  a.bytes = {std::byte{0}, std::byte{0}, std::byte{0x20}, std::byte{0x40}}; // 2.5
  d::CompareOptions masks;
  masks.target_masks = {{0, 4}};
  masks.base_masks = {{0, 4}};
  result = d::compare(a, b, masks);
  const auto score = d::strict_score(result);
  view = d::render_data_view(a, b, result, options);
  bool masked_value = false;
  for (const auto& row : view.rows)
    for (const auto& token : row.target->tokens)
      if (token.text == "2.5")
        masked_value = token.differs && token.masked;
  require(masked_value && d::strict_score(result) == score, "Typed value lost mask presentation or changed score");
  // The declared bit is unchanged even though a different bit in the same storage word differs.
  a = data({16, 0, 0, 0});
  b = data({0, 0, 0, 0});
  type = {};
  type.aggregate = true;
  type.size = 4;
  type.type_name = "Flags";
  type.layout_complete = true;
  d::DebugField field{"flag", "unsigned int", 0, 4, std::uint8_t{0}, std::uint8_t{1}};
  field.value_kind = K::UnsignedInteger;
  type.fields.push_back(field);
  b.debug_type = type;
  result = d::compare(a, b);
  view = d::render_data_view(a, b, result, options);
  bool equal_bit = false;
  for (const auto& token : view.rows.at(0).target->tokens)
    if (token.text == "0")
      equal_bit = !token.differs;
  require(equal_bit && result.strict_percent < 100, "Unrelated storage bits changed a bitfield value or disappeared");
  // Accepted symbolic words retain symbols; unlinked addends are never printed as linked values.
  a = data({0, 0, 0x40, 0});
  b = data({0, 0, 0, 0});
  type = {};
  type.size = 4;
  type.type_name = "int*";
  type.value_kind = K::Pointer32;
  b.debug_type = type;
  d::Reference ref;
  ref.type = 6;
  ref.width = 4;
  ref.target_name = "Target";
  a.references = b.references = {ref};
  result = d::compare(a, b);
  view = d::render_data_view(a, b, result, options);
  require(text(view).find(" = ") == std::string::npos && text(view, true).find(" = ") == std::string::npos &&
              text(view).find("Target") != std::string::npos,
          "Relocation addend became a typed literal value");
  a.references[0].state = b.references[0].state = d::ReferenceState::Rejected;
  result = d::compare(a, b);
  view = d::render_data_view(a, b, result, options);
  require(text(view).find("= 0x00400000") != std::string::npos,
          "Explicit numeric rejection lost ordinary literal interpretation");
  const auto expected = view;
  NativeTaskControl control;
  control.progress = [&](const auto&) {
    a = {};
    b = {};
    result = {};
  };
  const auto captured = d::render_data_view(a, b, result, options, &control);
  require(text(captured) == text(expected) && text(captured, true) == text(expected, true),
          "A callback changed captured scalar values");
}

void names_round_trip() {
  for (const auto mode : {d::DataViewMode::Hex, d::DataViewMode::Words,
                          d::DataViewMode::Strings, d::DataViewMode::Typed})
    require(d::data_view_mode(d::data_view_mode_name(mode)) == mode, "Data view mode name does not round-trip");
  for (const auto encoding :
       {d::StringEncoding::Ascii, d::StringEncoding::Windows1252,
        d::StringEncoding::ShiftJis, d::StringEncoding::Utf16Le})
    require(d::string_encoding(d::string_encoding_name(encoding)) == encoding, "String encoding name does not round-trip");
  require(!d::data_view_mode("Hex") && !d::string_encoding("utf16"), "Unknown data view names were accepted");
}
} // namespace
int main(int argc, char **argv) {
  return ::diffzilla::test::run(argc, argv, {
      {"field_lines_and_overlaps", field_lines_and_overlaps},
      {"realigned_rows", realigned_rows},
      {"masked_views", masked_views},
      {"padding_views", padding_views},
      {"string_encodings_escape_and_recover", string_encodings_escape_and_recover},
      {"symbolic_fields_equal_under_recorded_decisions", symbolic_fields_equal_under_recorded_decisions},
      {"references_keep_utf16_alignment", references_keep_utf16_alignment},
      {"rejected_fields_stay_numeric_and_missing_backing_shows", rejected_fields_stay_numeric_and_missing_backing_shows},
      {"view_limit_keeps_geometry_and_score", view_limit_keeps_geometry_and_score},
      {"progress_sees_sealed_inputs_and_cancellation_stops", progress_sees_sealed_inputs_and_cancellation_stops},
      {"bad_options_and_storage_are_refused", bad_options_and_storage_are_refused},
      {"bad_field_joins_are_refused", bad_field_joins_are_refused},
      {"invisible_controls_escape_and_zero_rows_keep_geometry", invisible_controls_escape_and_zero_rows_keep_geometry},
      {"progress_stop_midway_and_oversized_view_are_refused", progress_stop_midway_and_oversized_view_are_refused},
      {"word_rows_follow_an_independent_oracle", word_rows_follow_an_independent_oracle},
      {"typed_views", typed_views},
      {"scalar_views", scalar_views},
      {"names_round_trip", names_round_trip},
  });
}
