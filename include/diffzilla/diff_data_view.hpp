#pragma once
#include "diffzilla/diff.hpp"

namespace diffzilla::diff {
enum class DataViewMode { Hex, Words, Strings, Typed };
enum class StringEncoding { Ascii, Windows1252, ShiftJis, Utf16Le };
struct DataViewOptions {
  DataViewMode mode = DataViewMode::Hex;
  StringEncoding encoding = StringEncoding::Ascii;
  std::uint8_t word_size = 4;
  std::size_t row_limit = 8192;
  bool show_padding = false;
  // Hex unless the data has relocated fields, which read better one per line as Words.
  // The caller has not chosen a mode; DataView::mode says which one this was.
  bool prefer_fields = false;
  // Hex and Words: line up data that was inserted or removed, when that pairs more bytes than position does.
  // Display only: comparison results, and so scores, still compare by position. Not with masks.
  bool realign = false;
};
struct DataView {
  std::vector<Row> rows;
  std::size_t row_count = 0;
  std::vector<std::string> annotations;
  DataViewMode mode = DataViewMode::Hex;
  std::uint64_t realigned_bytes = 0; // bytes on one side only, when the rows were realigned
  bool rows_complete() const noexcept { return rows.size() == row_count; }
};
// Presentation of a positional-data result and its exact captured inputs.
// Field decisions come from Result, never from names or display text. No
// extent, score, reference decision or string terminator is inferred by this
// operation. Captures bounded owned inputs before invoking progress callbacks.
// Stable names: hex, words, strings, typed; ascii, windows-1252, shift-jis, utf-16le.
std::string_view data_view_mode_name(DataViewMode) noexcept;
std::optional<DataViewMode> data_view_mode(std::string_view) noexcept;
std::string_view string_encoding_name(StringEncoding) noexcept;
std::optional<StringEncoding> string_encoding(std::string_view) noexcept;
DataView render_data_view(const SymbolInput &, const SymbolInput &,
                          const Result &, DataViewOptions = {},
                          const NativeTaskControl * = nullptr);
} // namespace diffzilla::diff
