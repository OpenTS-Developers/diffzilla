#include "diff_report_json.hpp"
#include <algorithm>
#include <cmath>
#include <stdexcept>
#include <vector>

namespace diffzilla::diff::report_json
{
namespace
{
using Json = nlohmann::json;
// A subtype no other binary value in a report uses.
constexpr std::uint64_t compact_subtype = 0x6a73;

struct Count final : nlohmann::detail::output_adapter_protocol<char> {
    std::size_t size = 0;
    void write_character(char) override { ++size; }
    void write_characters(const char*, std::size_t count) override { size += count; }
};
struct Pieces final : nlohmann::detail::output_adapter_protocol<char> {
    const std::function<void(std::string_view)>& sink;
    std::string buffer;
    explicit Pieces(const std::function<void(std::string_view)>& target) : sink(target) { buffer.reserve(piece); }
    void write_character(char value) override
    {
        buffer.push_back(value);
        if (buffer.size() >= piece) flush();
    }
    void write_characters(const char* values, std::size_t count) override
    {
        buffer.append(values, count);
        if (buffer.size() >= piece) flush();
    }
    void flush()
    {
        if (!buffer.empty()) sink(buffer);
        buffer.clear();
    }
    static constexpr std::size_t piece = 1024 * 1024;
};
struct Append final : nlohmann::detail::output_adapter_protocol<char> {
    std::string text;
    void write_character(char value) override { text.push_back(value); }
    void write_characters(const char* values, std::size_t count) override { text.append(values, count); }
};

class Writer
{
  public:
    Writer(const nlohmann::detail::output_adapter_t<char>& out, int indent)
        : out_(out), serializer_(out, ' ', Json::error_handler_t::replace), pretty_(indent >= 0),
          step_(indent >= 0 ? static_cast<unsigned>(indent) : 0)
    {
    }
    void value(const Json& value, unsigned current)
    {
        if (is_compact(value)) return expand(value.get_binary(), current);
        if (value.is_object() && !value.empty()) {
            out_->write_characters(pretty_ ? "{\n" : "{", pretty_ ? 2 : 1);
            bool first = true;
            for (auto entry = value.begin(); entry != value.end(); ++entry) {
                if (!first) out_->write_characters(pretty_ ? ",\n" : ",", pretty_ ? 2 : 1);
                first = false;
                spaces(current + step_);
                key(entry.key());
                out_->write_characters(pretty_ ? ": " : ":", pretty_ ? 2 : 1);
                this->value(entry.value(), current + step_);
            }
            close('}', current);
            return;
        }
        if (value.is_array() && !value.empty()) {
            out_->write_characters(pretty_ ? "[\n" : "[", pretty_ ? 2 : 1);
            bool first = true;
            for (const auto& element : value) {
                if (!first) out_->write_characters(pretty_ ? ",\n" : ",", pretty_ ? 2 : 1);
                first = false;
                spaces(current + step_);
                this->value(element, current + step_);
            }
            close(']', current);
            return;
        }
        serializer_.dump(value, pretty_, false, step_, current);
    }

  private:
    void close(char bracket, unsigned current)
    {
        if (pretty_) {
            out_->write_character('\n');
            spaces(current);
        }
        out_->write_character(bracket);
    }
    void spaces(unsigned count)
    {
        if (!pretty_) return;
        if (blanks_.size() < count) blanks_.resize(std::max<std::size_t>(count, blanks_.size() * 2), ' ');
        out_->write_characters(blanks_.data(), count);
    }
    void key(const std::string& name)
    {
        // Names that need no escape are written as they are; any other goes through the serializer.
        for (const unsigned char c : name)
            if (c < 0x20 || c > 0x7e || c == '"' || c == '\\') return serializer_.dump(Json(name), false, false, 0);
        out_->write_character('"');
        out_->write_characters(name.data(), name.size());
        out_->write_character('"');
    }
    // The compact text has no white space outside its strings, so indenting it needs no parse.
    void expand(const Json::binary_t& bytes, unsigned current)
    {
        const auto* text = reinterpret_cast<const char*>(bytes.data());
        const auto size = bytes.size();
        if (!pretty_) return out_->write_characters(text, size);
        buffer_.clear();
        unsigned depth = current;
        const auto indent = [&] {
            buffer_.push_back('\n');
            buffer_.append(depth, ' ');
        };
        for (std::size_t n = 0; n < size; ++n) {
            const char c = text[n];
            if (c == '"') {
                const auto start = n++;
                while (n < size && text[n] != '"') n += text[n] == '\\' ? 2 : 1;
                if (n >= size) throw std::logic_error("Unterminated string in compact report JSON");
                buffer_.append(text + start, n + 1 - start);
            } else if (c == '{' || c == '[') {
                if (n + 1 < size && text[n + 1] == (c == '{' ? '}' : ']')) {
                    buffer_.push_back(c);
                    buffer_.push_back(text[++n]);
                    continue;
                }
                buffer_.push_back(c);
                depth += step_;
                indent();
            } else if (c == '}' || c == ']') {
                depth -= step_;
                indent();
                buffer_.push_back(c);
            } else if (c == ',') {
                buffer_.push_back(',');
                indent();
            } else if (c == ':') {
                buffer_.append(": ");
            } else {
                buffer_.push_back(c);
            }
        }
        out_->write_characters(buffer_.data(), buffer_.size());
    }

    const nlohmann::detail::output_adapter_t<char>& out_;
    nlohmann::detail::serializer<Json> serializer_;
    bool pretty_;
    unsigned step_;
    std::string blanks_ = std::string(64, ' ');
    std::string buffer_;
};
} // namespace

Json compact(const Json& value)
{
    const auto text = value.dump(-1, ' ', false, Json::error_handler_t::replace);
    return Json::binary(std::vector<std::uint8_t>(text.begin(), text.end()), compact_subtype);
}
bool is_compact(const Json& value) noexcept
{
    return value.is_binary() && value.get_binary().has_subtype() && value.get_binary().subtype() == compact_subtype;
}
void write(const nlohmann::detail::output_adapter_t<char>& out, const Json& value, int indent)
{
    Writer(out, indent).value(value, 0);
}
std::string dump(const Json& value, int indent, std::string_view suffix)
{
    auto count = std::make_shared<Count>();
    write(count, value, indent);
    auto append = std::make_shared<Append>();
    append->text.reserve(count->size + suffix.size());
    write(append, value, indent);
    if (append->text.size() != count->size) throw std::logic_error("Report JSON changed while it was written");
    append->text.append(suffix);
    return std::move(append->text);
}
bool written_unchanged(std::string_view text) noexcept
{
    for (std::size_t at = 0; at < text.size();) {
        const auto lead = static_cast<unsigned char>(text[at]);
        if (lead < 0x80) {
            ++at;
            continue;
        }
        std::size_t extra = 0;
        std::uint32_t code = 0;
        if ((lead & 0xe0) == 0xc0)
            extra = 1, code = lead & 0x1f;
        else if ((lead & 0xf0) == 0xe0)
            extra = 2, code = lead & 0x0f;
        else if ((lead & 0xf8) == 0xf0)
            extra = 3, code = lead & 0x07;
        else
            return false;
        if (text.size() - at <= extra)
            return false;
        for (std::size_t n = 1; n <= extra; ++n) {
            const auto next = static_cast<unsigned char>(text[at + n]);
            if ((next & 0xc0) != 0x80)
                return false;
            code = (code << 6) | (next & 0x3f);
        }
        if ((extra == 1 && code < 0x80) || (extra == 2 && code < 0x800) || (extra == 3 && code < 0x10000) ||
            code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff))
            return false;
        at += extra + 1;
    }
    return true;
}
std::string written_string(const std::string& value)
{
    if (written_unchanged(value))
        return value;
    return Json::parse(Json(value).dump(-1, ' ', false, Json::error_handler_t::replace)).get<std::string>();
}
bool written_null(const Json& value) noexcept
{
    return value.is_null() || (value.is_number_float() && !std::isfinite(value.get<double>()));
}
bool written_unsigned(const Json& value) noexcept
{
    return value.is_number_unsigned() || (value.is_number_integer() && value.get<std::int64_t>() >= 0);
}
bool written_number(const Json& value) noexcept
{
    return value.is_number() && !written_null(value);
}
void stream(const std::function<void(std::string_view)>& sink, const Json& value, int indent, std::string_view suffix)
{
    auto pieces = std::make_shared<Pieces>(sink);
    write(pieces, value, indent);
    pieces->write_characters(suffix.data(), suffix.size());
    pieces->flush();
}
} // namespace diffzilla::diff::report_json
