#include "diffzilla/coff.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/image.hpp"
#include "json.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <random>
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace {
void require(bool b, const char *message) {
  if (!b)
    throw std::runtime_error(message);
}
std::vector<std::byte> unhex(std::string_view value) {
  std::vector<std::byte> out;
  for (std::size_t n = 0; n < value.size(); n += 2)
    out.push_back(
        std::byte(std::stoul(std::string(value.substr(n, 2)), nullptr, 16)));
  return out;
}
d::SymbolInput scalar(std::string name, std::vector<std::byte> bytes) {
  d::SymbolInput out;
  out.name = std::move(name);
  out.bytes = std::move(bytes);
  out.size = out.bytes.size();
  out.storage = d::Storage::ReadOnlyData;
  out.extent_source = d::ExtentSource::Mapping;
  return out;
}
d::Object object(std::string name, std::vector<std::byte> bytes,
                 bool comdat = false, bool second = false) {
  Section section{"data",
                  ".rdata",
                  Rva{0x2000},
                  4,
                  SectionKind::ReadOnlyData,
                  InitializedData{std::move(bytes)},
                  false};
  std::vector<Symbol> symbols{{"value",
                               std::move(name),
                               SymbolBinding::External,
                               SymbolKind::Data,
                               DefinedSymbol{"data", 0},
                               {}}};
  if (second)
    symbols.push_back({"interior",
                       "inner",
                       SymbolBinding::Local,
                       SymbolKind::Data,
                       DefinedSymbol{"data", 1},
                       {}});
  auto artifact = emit_coff(ExportPlan({section}, std::move(symbols), {}));
  if (comdat) {
    // The public raw writer intentionally refuses native COMDAT proofs.
    // This generated reader fixture adds only the ordinary COFF declarations.
    const auto plain = d::parse_coff(artifact.bytes);
    const auto record =
        std::ranges::find_if(plain.symbols(), [](const auto &symbol) {
          return symbol.section_symbol;
        });
    require(record != plain.symbols().end(),
            "Missing generated section record");
    std::uint32_t table = 0;
    for (unsigned n = 0; n < 4; ++n)
      table |= std::uint32_t(std::to_integer<unsigned>(artifact.bytes[8 + n]))
               << (8 * n);
    artifact.bytes[20 + 36 + 1] |= std::byte{0x10};
    artifact.bytes[table + record->raw_index * 18 + 18 + 14] = std::byte{2};
  }
  return d::parse_coff(artifact.bytes);
}
void tests(const std::filesystem::path &directory) {
  std::size_t observations = 0, named = 0;
  for (const char *profile : {"msvc5", "msvc6", "msvc2022"}) {
    std::ifstream file(directory / (std::string(profile) + "-observed.json"));
    const auto document = nlohmann::json::parse(file);
    require(document.at("source_sha256") ==
                sha256(read_binary(directory / "probe.cpp")),
            "Compiler observation source identity changed");
    for (const auto &variant : document.at("variants"))
      for (const auto &record : variant.at("records")) {
        const auto name = record.at("name").get<std::string>();
        const auto value = d::parse_real_literal_name(name);
        if (!name.starts_with("__real@")) {
          require(value.status == d::RealNameStatus::Ordinary,
                  "User name became a compiler value name");
          ++named;
          continue;
        }
        require(value.status == d::RealNameStatus::Value,
                "Compiler fixture name was not decoded");
        const auto bytes = unhex(record.at("bytes").get<std::string>());
        require(bytes.size() >= value.width &&
                    std::equal(value.bytes().begin(), value.bytes().end(),
                               bytes.begin()),
                "Decoded name disagrees with real compiler bytes");
        require(d::real_literal_name(std::span(bytes).first(value.width),
                                     value.format) == name,
                "Stored bits did not regenerate exact compiler spelling");
        ++observations;
      }
  }
  require(observations >= 60 && named >= 8,
          "Compiler observation corpus incomplete");
  std::mt19937_64 random(1837);
  for (unsigned width : {4u, 8u})
    for (unsigned n = 0; n < 10000; ++n) {
      const auto bits = random();
      std::vector<std::byte> bytes(width);
      for (unsigned i = 0; i < width; ++i)
        bytes[i] = std::byte((bits >> (8 * i)) & 255);
      for (auto format :
           {d::RealNameFormat::RawBits, d::RealNameFormat::Extended})
        if (const auto name = d::real_literal_name(bytes, format)) {
          const auto value = d::parse_real_literal_name(*name);
          require(value.status == d::RealNameStatus::Value &&
                      value.width == width && !value.rounded &&
                      std::equal(value.bytes().begin(), value.bytes().end(),
                                 bytes.begin()),
                  "Bit-exact real name roundtrip failed");
        }
    }
  // VC6 spells the name from the unrounded double working value; the stored bytes are that
  // value rounded to nearest, ties to even. The first five names are every
  // such name in the corpus; the rest come from compiled cases.
  for (const auto &[name, stored] : std::initializer_list<
           std::pair<const char *, const char *>>{
           {"__real@4@3fef8000800080008000", "80008037"},
           {"__real@4@3ff583126e978d4fe000", "6f12833a"},
           {"__real@4@3ff78080808080808000", "8180803b"},
           {"__real@4@3ff9c90e560418937800", "560ec93c"},
           {"__real@4@3ffeb504f367f3bcd800", "f304353f"},
           {"__real@4@3ffbcccccccccccccccd", "cdcccc3d"},
           {"__real@4@3fff8000018000000000", "0200803f"},
           {"__real@4@3fff8000008000000000", "0000803f"},
           {"__real@4@3ffeffffff8000000000", "0000803f"},
           {"__real@4@3ffdaaaaaaaaaaaaa800", "abaaaa3e"},
           {"__real@4@bffdaaaaaaaaaaaaa800", "abaaaabe"},
           {"__real@4@3fff8000004000000000", "0000803f"},
           {"__real@8@3fff8000000000000400", "000000000000f03f"},
           {"__real@8@3fff8000000000000c00", "020000000000f03f"}}) {
    const auto value = d::parse_real_literal_name(name);
    const auto bytes = unhex(stored);
    require(value.status == d::RealNameStatus::Value && value.rounded &&
                value.format == d::RealNameFormat::Extended &&
                std::ranges::equal(value.bytes(), bytes),
            "A wider legacy name was not rounded to its stored bytes");
    require(d::real_literal_name(bytes, d::RealNameFormat::Extended) != name,
            "A rounded name was taken for the exact spelling");
  }
  // VC6's LIBCMT names +infinity this way; infinity and an exact NaN are
  // accepted and computed exactly.
  for (const auto &[name, stored] : std::initializer_list<
           std::pair<const char *, const char *>>{
           {"__real@8@7fff8000000000000000", "000000000000f07f"},
           {"__real@4@7fff8000000000000000", "0000807f"},
           {"__real@4@ffff8000000000000000", "000080ff"},
           {"__real@4@7fffc000000000000000", "0000c07f"}}) {
    const auto value = d::parse_real_literal_name(name);
    const auto bytes = unhex(stored);
    require(value.status == d::RealNameStatus::Value && !value.rounded &&
                std::ranges::equal(value.bytes(), bytes) &&
                d::real_literal_name(bytes, d::RealNameFormat::Extended) ==
                    name,
            "A non-finite legacy name was not decoded exactly");
  }
  for (const auto name :
       {"__real@unverified",
        // No integer bit, or an 80-bit subnormal.
        "__real@4@3fff4000000000000000", "__real@8@00008000000000000000",
        "__real@4@7fff4000000000000000",
        // Rounds up to infinity at the stored width.
        "__real@4@407effffff8000000000", "__real@8@43fefffffffffffffc00",
        // Too large for the stored width before rounding.
        "__real@4@407f8000000000000000",
        // A subnormal result with bits below the stored width.
        "__real@4@3f808000000000000001",
        // A NaN with bits below the stored width.
        "__real@4@7fffc000000000000001"})
    require(d::parse_real_literal_name(name).status ==
                d::RealNameStatus::Unsupported,
            "An unsupported legacy value name was accepted");
  require(!d::parse_real_literal_name("__real@4@3f808000000000000000")
               .rounded &&
              std::ranges::equal(
                  d::parse_real_literal_name("__real@4@3f808000000000000000")
                      .bytes(),
                  unhex("00004000")),
          "An exact subnormal name was refused");
  for (const auto bytes :
       {unhex("00000000"), unhex("00000080"), unhex("01000000"),
        unhex("ffff7f7f"), unhex("0100000000000000"),
        unhex("ffffffffffffef7f")}) {
    const auto name = *d::real_literal_name(bytes, d::RealNameFormat::Extended);
    const auto o = object(name, bytes);
    const auto input = d::read_rebuilt_symbol(o, *d::find_definition(o, name));
    require(input.extent_source == d::ExtentSource::ValueName &&
                d::compare(input, input).extent_confirmed,
            "Validated scalar extent remained inferred");
  }
  const auto one = unhex("0000803f");
  auto a = scalar("__real@3f800000", one);
  require(d::compare(a, a).complete, "Matching real payload refused");
  a.bytes[0] = std::byte{1};
  const auto mismatch = d::compare(a, a);
  require(!mismatch.complete && mismatch.strict_percent == 100 &&
              !mismatch.data_statistics->fully_matched(),
          "Equal bogus payloads counted as an exact real literal");
  a.name = "user_named_float";
  require(d::compare(a, a).complete,
          "User-named float received compiler naming rules");
  // A wider VC6 name over the bytes it rounds to is a complete row with a note.
  const std::string rounded_note = "Legacy __real@ name gives a wider value; "
                                   "the stored 4 bytes are that value rounded";
  auto wide_name = scalar("__real@4@3ff583126e978d4fe000", unhex("6f12833a"));
  const auto rounded = d::compare(wide_name, wide_name);
  require(rounded.complete && rounded.diagnostics.empty() &&
              rounded.strict_percent == 100 &&
              std::ranges::count(rounded.annotations,
                                 d::ComparisonAnnotation{rounded_note}) == 1,
          "A rounded legacy name over its stored bytes was not complete with "
          "one note");
  wide_name.bytes = unhex("6e12833a");
  const auto truncated = d::compare(wide_name, wide_name);
  require(!truncated.complete &&
              std::ranges::find(truncated.diagnostics,
                                std::string("Target: Real literal name does "
                                            "not match its stored bytes")) !=
                  truncated.diagnostics.end() &&
              std::ranges::count(truncated.annotations,
                                 d::ComparisonAnnotation{rounded_note}) == 0,
          "A rounded legacy name over other bytes was accepted");
  a = scalar("__real@3f800000", one);
  d::Reference field;
  field.type = 6;
  field.target_name = "pointer";
  a.references = {field};
  require(!d::compare(a, a).complete,
          "Relocated word was accepted as a real scalar");
  auto o = object("__real@3f800000", one, false, true);
  auto input =
      d::read_rebuilt_symbol(o, *d::find_definition(o, "__real@3f800000"));
  require(input.size == 4 && input.extent_source == d::ExtentSource::ValueName,
          "Interior view truncated known literal bytes");
  auto longer = one;
  longer.push_back(std::byte{0x41});
  o = object("__real@3f800000", longer);
  input = d::read_rebuilt_symbol(o, *d::find_definition(o, "__real@3f800000"));
  require(input.size == 5 && input.extent_source == d::ExtentSource::Inferred,
          "Unexplained scalar tail was silently dropped");
  o = object("ordinary", longer, true);
  input = d::read_rebuilt_symbol(o, *d::find_definition(o, "ordinary"));
  require(input.size == 5 &&
              input.extent_source == d::ExtentSource::CoffDataAllocation,
          "Unique data COMDAT allocation remained unknown");
  o = object("ordinary", longer, true, true);
  input = d::read_rebuilt_symbol(o, *d::find_definition(o, "ordinary"));
  require(input.extent_source == d::ExtentSource::Inferred,
          "Several data definitions became a unique allocation");
  // A caller must not pass merely because both relocation spellings match.
  for (bool correct : {false, true}) {
    Section code{
        "code", ".text",           Rva{0x1000},
        1,      SectionKind::Code, InitializedData{unhex("a100000000c3")}};
    Section data{"data",
                 ".rdata",
                 Rva{0x2000},
                 4,
                 SectionKind::ReadOnlyData,
                 InitializedData{correct ? one : unhex("00000040")},
                 false};
    const auto raw = emit_coff(ExportPlan(
        {code, data},
        {{"function", "caller", SymbolBinding::External, SymbolKind::Function,
          DefinedSymbol{"code", 0}, 6},
         {"literal",
          "__real@3f800000",
          SymbolBinding::External,
          SymbolKind::Data,
          DefinedSymbol{"data", 0},
          {}}},
        {{"field", "code", 1, RelocationKind::Dir32, "literal", 0}}));
    const auto captured = d::parse_coff(raw.bytes);
    const auto function = d::read_rebuilt_symbol(
        captured, *d::find_definition(captured, "caller"));
    require(function.references[0].target_value_hash ==
                sha256(correct ? one : unhex("00000040")),
            "Defined literal value evidence was not captured");
    require(d::compare(function, function).complete == correct,
            "Defined literal payload did not constrain caller equality");
  }
  // Missing external definitions remain linker declarations; known non-data
  // locations cannot pose as scalar definitions through extern relaxation.
  for (auto location : {d::Location::Undefined, d::Location::Absolute,
                        d::Location::Debug, d::Location::Common}) {
    Section code{
        "code", ".text",           Rva{0x1000},
        1,      SectionKind::Code, InitializedData{unhex("a100000000c3")}};
    Symbol literal{"literal",        "__real@00000000", SymbolBinding::External,
                   SymbolKind::Data, UndefinedSymbol{}, {}};
    auto raw = emit_coff(ExportPlan(
        {code},
        {{"function", "caller", SymbolBinding::External, SymbolKind::Function,
          DefinedSymbol{"code", 0}, 6},
         literal},
        {{"field", "code", 1, RelocationKind::Dir32, "literal", 0}}));
    if (location != d::Location::Undefined) {
      const auto primary =
          std::ranges::find(raw.symbols, std::string("literal"),
                            &CoffSymbolRecord::id)
              ->index;
      std::uint32_t table = 0;
      for (unsigned n = 0; n < 4; ++n)
        table |= std::uint32_t(std::to_integer<unsigned>(raw.bytes[8 + n]))
                 << (8 * n);
      if (location == d::Location::Common)
        raw.bytes[table + primary * 18 + 8] = std::byte{4};
      const auto section = location == d::Location::Common     ? 0u
                           : location == d::Location::Absolute ? 0xffffu
                                                               : 0xfffeu;
      raw.bytes[table + primary * 18 + 12] = std::byte(section & 255);
      raw.bytes[table + primary * 18 + 13] = std::byte(section >> 8);
    }
    const auto captured = d::parse_coff(raw.bytes);
    const auto function =
        d::read_symbol(captured, *d::find_definition(captured, "caller"));
    require(d::compare(function, function).complete ==
                (location == d::Location::Undefined),
            "Non-data literal definition was relaxed as an external");
  }
  {
    Section code{
        "code", ".text",           Rva{0x1000},
        1,      SectionKind::Code, InitializedData{unhex("a100000000c3")}};
    Section metadata{"metadata",
                     ".debug$S",
                     Rva{0x2000},
                     4,
                     SectionKind::ReadOnlyData,
                     InitializedData{unhex("00000000")}};
    const auto raw = emit_coff(ExportPlan(
        {code, metadata},
        {{"function", "caller", SymbolBinding::External, SymbolKind::Function,
          DefinedSymbol{"code", 0}, 6},
         {"literal",
          "__real@00000000",
          SymbolBinding::External,
          SymbolKind::Data,
          DefinedSymbol{"metadata", 0},
          {}}},
        {{"field", "code", 1, RelocationKind::Dir32, "literal", 0}}));
    const auto captured = d::parse_coff(raw.bytes);
    const auto function =
        d::read_symbol(captured, *d::find_definition(captured, "caller"));
    require(!d::compare(function, function).complete,
            "Discarded metadata posed as initialized scalar storage");
  }
  auto caller = scalar("caller", unhex("a100000000c3"));
  caller.storage = d::Storage::Code;
  field.offset = 1;
  field.target_name = "__real@3f800000";
  field.target_value_hash = sha256(unhex("00000040"));
  caller.references = {field};
  require(!d::compare(caller, caller).complete,
          "Wrong referenced literal passed name-only comparison");
  field.target_value_hash = sha256(one);
  caller.references = {field};
  require(d::compare(caller, caller).complete,
          "Correct referenced literal was refused");
  caller.references[0].state = d::ReferenceState::Rejected;
  caller.references[0].target_value_hash = sha256(unhex("00000040"));
  require(d::compare(caller, caller).complete,
          "Rejected numeric field became a literal reference");
  std::cout << observations
            << " compiler scalar observations; bit and extent checks passed\n";
}
} // namespace
int main(int argc, char **argv) {
  try {
    if (argc != 2)
      throw std::runtime_error("Expected fixture directory");
    tests(argv[1]);
    return 0;
  } catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
  }
}
