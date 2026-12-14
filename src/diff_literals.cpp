#include "diffzilla/diff_literals.hpp"
#include "diff_literal_bytes.hpp"
#include "diffzilla/image.hpp"
#include <algorithm>
#include <bit>
#include <charconv>
#include <map>

namespace diffzilla::diff {
namespace {
bool number(std::string_view text, std::uint64_t &value) noexcept {
  if (text.empty())
    return false;
  const auto parsed =
      std::from_chars(text.data(), text.data() + text.size(), value, 16);
  return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size();
}
std::string hex(std::uint64_t value, unsigned width) {
  constexpr char digits[] = "0123456789abcdef";
  std::string out(width, '0');
  for (unsigned n = 0; n < width; ++n) {
    out[width - n - 1] = digits[value & 15];
    value >>= 4;
  }
  return out;
}
std::uint64_t bits(std::span<const std::byte> bytes) {
  std::uint64_t out = 0;
  for (std::size_t n = 0; n < bytes.size(); ++n)
    out |= std::uint64_t(std::to_integer<unsigned>(bytes[n])) << (8 * n);
  return out;
}
} // namespace
RealLiteralName parse_real_literal_name(std::string_view name) noexcept {
  RealLiteralName out;
  if (!name.starts_with("__real@"))
    return out;
  out.status = RealNameStatus::Unsupported;
  out.problem = "Unrecognized __real@ value-name format";
  name.remove_prefix(7);
  std::uint64_t value = 0;
  if ((name.size() == 8 || name.size() == 16) && number(name, value)) {
    out.width = static_cast<std::uint8_t>(name.size() / 2);
    out.status = RealNameStatus::Value;
  } else if (name.size() == 22 && (name[0] == '4' || name[0] == '8') &&
             name[1] == '@') {
    out.format = RealNameFormat::Extended;
    out.width = static_cast<std::uint8_t>(name[0] - '0');
    std::uint64_t header = 0, mantissa = 0;
    if (!number(name.substr(2, 4), header) || !number(name.substr(6), mantissa))
      return out;
    // The name is the 80-bit form of the compiler's working value: sign, a
    // 15-bit exponent with bias 16383 and a 64-bit mantissa whose top bit is
    // the integer bit. VC6 folds float constants in double and spells the
    // name from the unrounded result, so a __real@4@ name can carry bits below float
    // precision. The stored bytes are that value rounded to the stored width,
    // to nearest with ties to even; a carry out of the mantissa adds one to the
    // exponent. Compiled cases and every VC6 name in the corpus follow this.
    const auto exponent = static_cast<unsigned>(header & 0x7fff);
    const unsigned precision = out.width == 4 ? 23 : 52,
                   exponent_bits = out.width == 4 ? 8 : 11;
    const int bias = out.width == 4 ? 127 : 1023;
    const auto fraction_mask = (std::uint64_t{1} << precision) - 1;
    const auto integer_bit = std::uint64_t{1} << 63;
    const int normal_shift = 63 - static_cast<int>(precision);
    const auto below = mantissa & ((std::uint64_t{1} << normal_shift) - 1);
    value = (header >> 15) << (precision + exponent_bits);
    const auto refuse = [&](std::string_view problem) {
      out.problem = problem;
      return out;
    };
    if (exponent == 0x7fff) {
      // Infinity or NaN: the stored exponent is all ones and the fraction is
      // the mantissa below its integer bit. Rounding does not apply here.
      if (!(mantissa & integer_bit))
        return refuse("Legacy __real@ name does not encode a normal 80-bit value");
      if (below)
        return refuse("Legacy __real@ name gives a NaN with bits below the stored width");
      value |= (((std::uint64_t{1} << exponent_bits) - 1) << precision) |
               ((mantissa >> normal_shift) & fraction_mask);
    } else if (exponent || mantissa) {
      if (!exponent || !(mantissa & integer_bit))
        return refuse("Legacy __real@ name does not encode a normal 80-bit value");
      int e = static_cast<int>(exponent) - 16383;
      const int min_normal = 1 - bias;
      if (e >= min_normal) {
        auto keep = mantissa >> normal_shift;
        const auto half = std::uint64_t{1} << (normal_shift - 1);
        if (below > half || (below == half && (keep & 1)))
          ++keep;
        if (keep >> (precision + 1)) {
          keep >>= 1;
          ++e;
        }
        if (e > bias)
          return refuse("Legacy __real@ name rounds to infinity at the stored width");
        out.rounded = below != 0;
        value |= (std::uint64_t(e + bias) << precision) | (keep & fraction_mask);
      } else {
        // A subnormal result is accepted only when it is exact: no compiled
        // case shows how VC6 rounds one.
        const int shift = 63 + min_normal - static_cast<int>(precision) - e;
        if (shift >= 64 || (mantissa & ((std::uint64_t{1} << shift) - 1)))
          return refuse("Legacy __real@ name gives a subnormal value with bits below the stored width");
        const auto fraction = mantissa >> shift;
        if (!fraction || fraction > fraction_mask)
          return refuse("Legacy __real@ name gives a subnormal value with bits below the stored width");
        value |= fraction;
      }
    }
    out.status = RealNameStatus::Value;
  } else
    return out;
  for (unsigned n = 0; n < out.width; ++n)
    out.value[n] = std::byte((value >> (8 * n)) & 255);
  out.problem = {};
  return out;
}
std::optional<std::string> real_literal_name(std::span<const std::byte> bytes,
                                             RealNameFormat format) {
  if (bytes.size() != 4 && bytes.size() != 8)
    return {};
  const auto value = bits(bytes);
  if (format == RealNameFormat::RawBits)
    return "__real@" + hex(value, static_cast<unsigned>(bytes.size() * 2));
  if (format != RealNameFormat::Extended)
    return {};
  const unsigned precision = bytes.size() == 4 ? 23 : 52,
                 exponent_bits = bytes.size() == 4 ? 8 : 11;
  const int bias = bytes.size() == 4 ? 127 : 1023;
  const auto fraction = value & ((std::uint64_t{1} << precision) - 1);
  const auto exponent =
      (value >> precision) & ((std::uint64_t{1} << exponent_bits) - 1);
  std::uint64_t header = (value >> (precision + exponent_bits)) << 15,
                mantissa = 0;
  if (exponent == ((std::uint64_t{1} << exponent_bits) - 1)) {
    // Infinity or NaN, as VC6's LIBCMT names +infinity:
    // __real@8@7fff8000000000000000.
    header |= 0x7fff;
    mantissa = (std::uint64_t{1} << 63) | (fraction << (63 - precision));
  } else if (exponent) {
    header |= std::uint64_t(static_cast<int>(exponent) - bias + 16383);
    mantissa = ((std::uint64_t{1} << precision) | fraction) << (63 - precision);
  } else if (fraction) {
    const auto top = static_cast<unsigned>(std::bit_width(fraction) - 1);
    header |= std::uint64_t(1 - bias - static_cast<int>(precision) +
                            static_cast<int>(top) + 16383);
    mantissa = fraction << (63 - top);
  }
  return "__real@" + std::to_string(bytes.size()) + "@" + hex(header, 4) +
         hex(mantissa, 16);
}
void capture_real_literal_values(SymbolInput &input, const PeImage &image,
                                 const NativeTaskControl *control) {
  capture_real_literal_values_source(input,image,nullptr,control);
}
void capture_real_literal_values_source(SymbolInput &input,const PeImage &image,
                                       const PostLinkPatchSet* compiler,const NativeTaskControl *control) {
  std::map<std::pair<std::uint64_t, std::uint8_t>, std::string> values;
  for (auto &field : input.references) {
    detail::task_checkpoint(control);
    if (field.weak_target) {
      field.target_value_hash.reset();
      continue;
    }
    if (field.state == ReferenceState::Rejected)
      continue;
    const auto literal = parse_real_literal_name(field.target_name);
    if (literal.status != RealNameStatus::Value)
      continue;
    field.target_value_hash.reset();
    if (!field.target_address || *field.target_address < image.image_base() ||
        *field.target_address - image.image_base() > UINT32_MAX ||
        !image.file_offset(Rva{static_cast<std::uint32_t>(
                               *field.target_address - image.image_base())},
                           literal.width)) {
      if (input.diagnostics.size() < 256)
        input.diagnostics.push_back(
            "Mapped real literal has no complete record of its initialized value");
      continue;
    }
    const auto key = std::pair{*field.target_address, literal.width};
    auto found = values.find(key);
    if (found == values.end())
      try {
        const auto start=static_cast<std::uint32_t>(*field.target_address-image.image_base());
        NativeTaskControl silent;if(control)silent.stop_token=control->stop_token;
        const auto bytes=compiler ? read_pre_link(image,*compiler,PostLinkLocation::Rva,start,literal.width,{},&silent).bytes
                                  : image.read(Rva{start},literal.width);
        found=values.emplace(key,sha256(bytes)).first;
      } catch(const ValidationError&) {
        if(!compiler)throw;
        if(input.diagnostics.size()<256)input.diagnostics.push_back("Mapped real literal has no known value from the compiler");
        continue;
      }
    field.target_value_hash = found->second;
  }
}

void capture_numbered_data_source(SymbolInput& input, const PeImage& image, const PostLinkPatchSet* compiler,
                                  const NativeTaskControl* control) {
  constexpr std::uint32_t wanted = 16;
  for (auto& field : input.references) {
    detail::task_checkpoint(control);
    field.target_data.reset();
    field.target_data_relocated.clear();
    if (field.weak_target || field.state != ReferenceState::Accepted || !field.target_address ||
        !generated_data_name(field.target_name))
      continue;
    const auto address = static_cast<std::int64_t>(*field.target_address) + field.addend - std::int64_t(image.image_base());
    if (address < 0 || address > UINT32_MAX)
      continue;
    const auto start = static_cast<std::uint32_t>(address);
    std::uint32_t length = wanted;
    while (length && !image.file_offset(Rva{start}, length))
      --length;
    if (!length)
      continue;
    try {
      NativeTaskControl silent;
      if (control)
        silent.stop_token = control->stop_token;
      const auto bytes = compiler ? read_pre_link(image, *compiler, PostLinkLocation::Rva, start, length, {}, &silent).bytes
                                  : image.read(Rva{start}, length);
      field.target_data = std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    } catch (const ValidationError&) {
      if (!compiler)
        throw;
    }
  }
}

std::optional<std::string> real_literal_definition_problem(const Object& public_object,std::size_t index,
    std::size_t& work,const NativeTaskControl* control)
{
    const auto object=public_object;
    detail::task_checkpoint(control);
    if(index>=object.symbols().size()) throw ValidationError("Literal symbol index is out of range");
    const auto& symbol=object.symbols()[index];
    const auto value=parse_real_literal_name(symbol.name);
    if(value.status==RealNameStatus::Ordinary) return {};
    if(value.status==RealNameStatus::Unsupported) return std::string(value.problem);
    if(symbol.location==Location::Undefined) return {};
    if(symbol.location!=Location::Defined || !symbol.section)
        return "Compiler literal fallback has unsupported storage";
    const auto& section=object.sections()[*symbol.section];
    const auto bytes=object.bytes(section);
    if(symbol.value>bytes.size() || value.width>bytes.size()-symbol.value)
        return "Compiler literal fallback lacks complete initialized bytes";
    for(const auto& field:section.relocations) {
        detail::task_checkpoint(control);
        if(work>=4000000) return "Compiler literal inspection work limit exceeded";
        ++work;
        if(!field.raw_type) continue;
        if((field.width && std::uint64_t(field.offset)+field.width<=symbol.value)
            || field.offset>=std::uint64_t(symbol.value)+value.width) continue;
        return "Compiler literal fallback contains a symbolic or unknown field";
    }
    if(!std::ranges::equal(bytes.subspan(symbol.value,value.width),value.bytes()))
        return "Compiler literal fallback name does not match stored bytes";
    return {};
}

} // namespace diffzilla::diff
