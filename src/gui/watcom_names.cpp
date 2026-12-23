#include "gui/watcom_names.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

// The format, from inside to outside:
//   name     W? symbol scope* type
//   symbol   text$ | a digit for an earlier identifier | $ and two letters for an operator or generated object
//   scope    :symbol | :.number$ for a block | :?symbol type for a function
//   template :: after a symbol or function, then its arguments: 1type | 0digits(z|y) | ?symbol scope* type for an address
//   type     modifiers, then a letter, $symbol scope*$, (types)type, [n]type, p type, r type or m$symbol scope*$type
//   object   $W, two letters, two base-36 digits with the length of its own text, that text, $
// Unlike Watcom's tools, the text leaves out "near": everything in a flat 32-bit program is near.

namespace diffzilla::gui {
namespace {

constexpr std::size_t depth_limit = 64;
constexpr std::size_t output_limit = 32768;

struct Failure {};

[[noreturn]] void fail() { throw Failure{}; }

bool digit(char value) { return value >= '0' && value <= '9'; }

bool word(char value)
{
    return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') || digit(value) || value == '_';
}

unsigned base36(char value)
{
    if (digit(value)) return static_cast<unsigned>(value - '0');
    if (value < 'a' || value > 'z') fail();
    return static_cast<unsigned>(value - 'a') + 10;
}

// A declaration is written around its name: "int (*" name ")(char)".
struct Type {
    std::string left, right;
    bool function = false; // left and right are the result type
    bool array = false;    // a pointer to it needs parentheses
    std::string parameters, qualifiers, distance;
};

void append_word(std::string& text, std::string_view next)
{
    if (next.empty()) return;
    const auto pointer = [](char value) { return value == '*' || value == '&'; };
    if (!text.empty() && text.back() != '(' && !(pointer(text.back()) && pointer(next.front()))) text += ' ';
    text += next;
}

std::string declare(const Type& type, std::string_view name)
{
    std::string out = type.left;
    if (type.function) append_word(out, type.distance);
    append_word(out, name);
    if (type.function) out += type.parameters + type.qualifiers;
    return out + type.right;
}

enum class Role { Text, Block, Constructor, Destructor, Conversion };

struct Part {
    Role role = Role::Text;
    std::string text;
    std::string detail{};        // replaces the text in a signature
    std::string arguments{};     // <...>
    std::optional<Type> function{}; // the part is a function with this type
};

constexpr std::array<std::string_view, 11> assignments{"=", "*=", "+=", "-=", "/=", "%=", ">>=", "<<=", "&=", "|=", "^="};
constexpr std::array<std::string_view, 6> relations{"==", "!=", "<", "<=", ">", ">="};
constexpr std::array<std::string_view, 21> operators{">>", "<<", "!", "[]", "->", "*", "++", "--", "-", "+", "&", "->*",
    "/", "%", ",", "()", "~", "^", "|", "&&", "||"};

class Reader {
public:
    explicit Reader(std::string_view text) : text_(text) {}

    WatcomName whole()
    {
        std::vector<Part> parts;
        parts.push_back(symbol());
        // The own text of a generated object can say which class it is for.
        if (!class_.empty()) parts.insert(parts.end(), class_.begin(), class_.end());
        scopes(parts);
        auto type = this->type();
        end();
        // The type of a generated object says nothing about it.
        return {qualified(parts, type, false), generated_ ? qualified(parts, type, true) : full(parts, type)};
    }

private:
    char peek(std::size_t ahead = 0) const { return at_ + ahead < text_.size() ? text_[at_ + ahead] : '\0'; }
    bool take(char value)
    {
        if (peek() != value || at_ >= text_.size()) return false;
        ++at_;
        return true;
    }
    void need(char value) { if (!take(value)) fail(); }
    void end() const { if (at_ != text_.size()) fail(); }

    void spend(std::size_t size)
    {
        if (size > output_limit - spent_) fail();
        spent_ += size;
    }

    struct Depth {
        explicit Depth(Reader& reader) : reader(reader) { if (++reader.depth_ > depth_limit) fail(); }
        ~Depth() { --reader.depth_; }
        Depth(const Depth&) = delete;
        Depth& operator=(const Depth&) = delete;
        Reader& reader;
    };

    std::string identifier(bool scope)
    {
        if (digit(peek())) {
            const auto index = static_cast<std::size_t>(peek() - '0');
            ++at_;
            if (index >= earlier_.size()) fail();
            spend(earlier_[index].size());
            return std::string(earlier_[index]);
        }
        const auto start = at_;
        if (peek() == '.') ++at_;
        while (word(peek())) ++at_;
        const auto found = text_.substr(start, at_ - start);
        if (found.empty() || found == ".") fail();
        need('$');
        // The compiler doesn't number blocks, although WLINK and WDIS count them when they read a name.
        if (!(scope && found.front() == '.') && earlier_.size() < 10) earlier_.push_back(found);
        spend(found.size());
        return std::string(found);
    }

    Part operation()
    {
        const char group = peek(), code = peek(1);
        at_ += 2;
        if (at_ > text_.size()) fail();
        const auto pick = [&](const auto& table) -> Part {
            const auto index = static_cast<std::size_t>(code - 'a');
            if (code < 'a' || index >= table.size()) fail();
            return {Role::Text, "operator" + std::string(table[index])};
        };
        if (group == 'a') return pick(assignments);
        if (group == 'r') return pick(relations);
        if (group == 'o') return pick(operators);
        if (group == 'c' && code == 't') return {Role::Constructor, {}};
        if (group == 'c' && code == 'v') return {Role::Conversion, {}};
        if (group == 'd' && code == 't') return {Role::Destructor, {}};
        if (group == 'n' && code == 'w') return {Role::Text, "operator new"};
        if (group == 'n' && code == 'a') return {Role::Text, "operator new[]"};
        if (group == 'd' && code == 'l') return {Role::Text, "operator delete"};
        if (group == 'd' && code == 'a') return {Role::Text, "operator delete[]"};
        // Only a whole name is a generated object.
        if (group == 'W' && at_ == 3) return object(code);
        if (group == 'T' && code == 'E') { need('$'); return {Role::Text, "`anonymous enum'"}; }
        fail();
    }

    // The own text of a generated object is a name of its own, with its own numbering of identifiers.
    Part object(char first)
    {
        const char second = peek();
        ++at_;
        const auto high = base36(peek()), size = high * 36 + base36(peek(1));
        at_ += 2;
        if (depth_ != 0 || size > text_.size() - at_) fail();
        const auto own = text_.substr(at_, size);
        at_ += size;
        need('$');
        generated_ = true;
        // It takes the place of an identifier.
        earlier_.push_back(own);
        Reader inner(own);
        inner.depth_ = 1;
        const auto kind = std::string{first, second};
        const auto described = [](std::string text) { return Part{Role::Text, '`' + std::move(text) + '\''}; };
        if (kind == "vf" || kind == "vb" || kind == "va") {
            const auto offset = inner.offset();
            inner.scopes(class_);
            inner.end();
            auto part = described(kind == "vf" ? "vftable" : kind == "vb" ? "vbtable" : "RTTI");
            if (offset != 0) part.text += " at offset " + std::to_string(offset);
            return part;
        }
        if (kind == "ts" || kind == "th" || kind == "ti") {
            const auto type = declare(inner.type(), {});
            inner.end();
            return {Role::Text, type + (kind == "ts" ? " `type signature'" : kind == "th" ? " `throw information'" : " `type id'")};
        }
        if (kind == "da" || kind == "cm") {
            if (own.empty() || own.size() > 9) fail();
            for (const auto value : own) if (!digit(value)) fail();
            return described((kind == "da" ? "destructor for an array of " : "state table command ") + std::string(own));
        }
        if (kind == "bi" && own.empty()) return described("initialized flag");
        if (kind == "si" || kind == "mp" || kind == "df") {
            std::vector<Part> parts{inner.symbol()};
            // A constructor or destructor has the name of the class around the object, which comes later.
            if (parts.front().role == Role::Constructor) parts.front() = {Role::Text, "constructor"};
            if (parts.front().role == Role::Destructor) parts.front() = {Role::Text, "destructor"};
            inner.scopes(parts);
            const auto type = inner.type();
            std::string text = kind == "si" ? "initial value of " : "member pointer thunk to ";
            if (kind == "df") {
                const auto start = inner.at_;
                int index = 0;
                for (; digit(inner.peek()) && inner.at_ - start < 3; ++inner.at_) index = index * 10 + (inner.peek() - '0');
                if (inner.at_ == start) fail();
                text = "default argument " + std::to_string(index + 1) + " of ";
            }
            inner.end();
            auto part = described(text + inner.qualified(parts, type, false));
            parts.front().function = type;
            part.detail = described(text + inner.qualified(parts, type, true)).text;
            return part;
        }
        if (kind == "vt") {
            // The name again, the class that has the function, how to reach it, and the whole function.
            if (inner.take('$') || inner.take('.')) while (inner.at_ < own.size() && inner.peek() != ':') ++inner.at_;
            while (word(inner.peek())) ++inner.at_;
            std::vector<Part> target;
            inner.scopes(target);
            if (target.empty()) fail();
            if (!inner.take('c')) inner.offset();
            inner.need('$');
            target.clear();
            inner.scopes(target);
            auto function = inner.symbol();
            function.function = inner.type();
            inner.end();
            const auto type = *function.function;
            target.insert(target.begin(), std::move(function));
            auto part = described("virtual function thunk to " + inner.qualified(target, type, false));
            part.detail = described("virtual function thunk to " + inner.qualified(target, type, true)).text;
            return part;
        }
        fail();
    }

    std::uint32_t offset()
    {
        need('o');
        std::uint32_t value = 0;
        int digits = 0;
        for (; digit(peek()) || (peek() >= 'a' && peek() <= 'z'); ++at_, ++digits) {
            if (digits == 6) fail();
            value = value * 36 + base36(peek());
        }
        if (digits == 0) fail();
        return value;
    }

    Part symbol(bool scope = false)
    {
        if (take('$')) return operation();
        auto text = identifier(scope);
        if (text.front() != '.') return {Role::Text, std::move(text)};
        if (scope) return {Role::Block, std::move(text)};
        if (text == ".fn_init") return {Role::Text, "`module initializer'"};
        if (text == ".mod_init") return {Role::Text, "`module initializer pointer'"};
        return {Role::Text, std::move(text)};
    }

    std::string arguments()
    {
        const Depth depth(*this);
        std::string out = "<";
        for (;;) {
            std::string next;
            if (take('1')) {
                next = declare(type(), {});
            } else if (take('0')) {
                std::uint64_t value = 0;
                const auto start = at_;
                for (; peek() != 'y' && peek() != 'z'; ++at_) {
                    const auto part = base36(peek());
                    if (part >= 32 || value >> 59 != 0) fail();
                    value = value * 32 + part;
                }
                if (at_ == start) fail();
                next = (peek() == 'y' ? "-" : "") + std::to_string(value);
                spend(next.size());
                ++at_;
            } else if (take('?')) {
                std::vector<Part> parts{symbol()};
                scopes(parts);
                next = '&' + qualified(parts, type(), false);
                spend(next.size());
            } else break;
            if (out.size() > 1) out += ", ";
            out += next;
        }
        if (out.size() == 1) fail();
        return out + '>';
    }

    void scopes(std::vector<Part>& parts)
    {
        while (take(':')) {
            if (take(':')) {
                if (parts.empty() || parts.back().role != Role::Text || !parts.back().arguments.empty()) fail();
                parts.back().arguments = arguments();
            } else if (take('?')) {
                const Depth depth(*this);
                auto part = symbol();
                part.function = type();
                if (!part.function->function) fail();
                parts.push_back(std::move(part));
            } else {
                parts.push_back(symbol(true));
            }
        }
    }

    std::string class_name()
    {
        std::vector<Part> parts{symbol()};
        scopes(parts);
        need('$');
        return qualified(parts, {}, true);
    }

    Type type()
    {
        const Depth depth(*this);
        bool is_unsigned = false, is_const = false, is_volatile = false;
        std::string distance;
        for (;; ++at_) {
            const char next = peek();
            if (next == 'n') continue;
            if (next == 'u') { if (std::exchange(is_unsigned, true)) fail(); }
            else if (next == 'x') is_const = true;
            else if (next == 'y') is_volatile = true;
            else if ((next == 'f' || next == 'g' || next == 'h') && distance.empty())
                distance = next == 'f' ? "__far" : next == 'g' ? "__far16" : "__huge";
            else if (next == 'j' && distance.empty()) distance = based();
            else break;
        }
        const char code = peek();
        ++at_;
        Type out;
        if (code == '(' || code == '.') {
            if (is_unsigned || is_const || is_volatile) fail();
            if (code == '.') {
                for (;; ++at_) {
                    const char next = peek();
                    if (next == 'x') out.qualifiers += " const";
                    else if (next == 'y') out.qualifiers += " volatile";
                    else if (next == 'f') out.qualifiers += " __far";
                    else if (next != 'n') break;
                    if (out.qualifiers.size() > 32) fail();
                }
                need('(');
            }
            out.function = true;
            out.distance = std::move(distance);
            out.parameters = "(";
            while (!take(')')) {
                if (out.parameters.size() > 1) out.parameters += ", ";
                out.parameters += declare(type(), {});
                spend(2);
            }
            out.parameters += ')';
            if (take('_')) return out;
            auto result = type();
            if (result.function || result.array) fail();
            out.left = std::move(result.left);
            out.right = std::move(result.right);
            return out;
        }
        if (code == '[') {
            std::string size = "[";
            for (; peek() != ']'; ++at_) {
                if (!digit(peek()) || size.size() > 10) fail();
                size += peek();
            }
            ++at_;
            spend(size.size() + 1);
            if (is_unsigned) fail();
            out = type();
            if (out.function) fail();
            qualify(out.left, is_const, is_volatile, distance);
            out.right = size + ']' + out.right;
            out.array = true;
            return out;
        }
        if (code == 'p' || code == 'r' || code == 'm') {
            if (is_unsigned) fail();
            std::string mark = code == 'r' ? "&" : "*";
            if (code == 'm') {
                need('$');
                mark = class_name() + "::*";
            }
            auto target = type();
            spend(8);
            if (target.function || target.array) {
                out.left = std::move(target.left);
                append_word(out.left, "(");
                if (target.function && !target.distance.empty()) out.left += target.distance + ' ';
                out.left += mark;
                out.right = ')' + target.parameters + target.qualifiers + target.right;
            } else {
                out.left = std::move(target.left);
                append_word(out.left, mark);
                out.right = std::move(target.right);
            }
            qualify(out.left, is_const, is_volatile, distance);
            return out;
        }
        if (code == '$') {
            if (is_unsigned) fail();
            out.left = class_name();
        } else {
            out.left = basic(code, is_unsigned);
            spend(out.left.size());
        }
        qualify(out.left, is_const, is_volatile, distance);
        return out;
    }

    // Stays on the last character.
    std::string based()
    {
        ++at_;
        if (peek() == 's') return "__based(__self)";
        if (peek() == 'v') return "__based(void)";
        if (peek() != 'l') fail();
        const auto high = base36(peek(1)), size = high * 36 + base36(peek(2));
        if (size == 0 || size >= text_.size() - at_ - 2) fail();
        const auto segment = text_.substr(at_ + 3, size);
        at_ += 2 + size;
        spend(size);
        return "__based(\"" + std::string(segment) + "\")";
    }

    static std::string basic(char code, bool is_unsigned)
    {
        const std::string sign = is_unsigned ? "unsigned " : "";
        switch (code) {
        case 'c': return is_unsigned ? "unsigned char" : "signed char";
        case 'i': return sign + "int";
        case 'l': return sign + "long";
        case 's': return sign + "short";
        case 'z': return sign + "__int64";
        default: break;
        }
        if (is_unsigned) fail();
        switch (code) {
        case 'a': return "char";
        case 'b': return "float";
        case 'd': return "double";
        case 'e': return std::string(3, '.'); // the C++ token for more arguments, not an ellipsis in text
        case 'q': return "bool";
        case 't': return "long double";
        case 'v': return "void";
        case 'w': return "wchar_t";
        default: fail();
        }
    }

    void qualify(std::string& text, bool is_const, bool is_volatile, std::string_view distance)
    {
        spend((is_const ? 6u : 0u) + (is_volatile ? 9u : 0u) + distance.size());
        if (is_const) append_word(text, "const");
        if (is_volatile) append_word(text, "volatile");
        append_word(text, distance);
    }

    // The parts are stored from the inside out, and read from the outside in.
    std::string qualified(const std::vector<Part>& parts, const Type& own, bool with_parameters)
    {
        std::string out;
        for (auto i = parts.size(); i-- > 0;) {
            const auto& part = parts[i];
            if (!out.empty()) out += "::";
            const auto& type = part.function ? *part.function : own;
            if (part.role == Role::Constructor || part.role == Role::Destructor) {
                if (i + 1 == parts.size() || parts[i + 1].role != Role::Text || parts[i + 1].function) fail();
                if (part.role == Role::Destructor) out += '~';
                spend(parts[i + 1].text.size());
                out += parts[i + 1].text;
            } else if (part.role == Role::Conversion) {
                if (!type.function) fail();
                const auto target = type.left + type.right;
                if (target.empty()) fail();
                spend(target.size());
                out += "operator " + target;
            } else {
                out += (with_parameters && !part.detail.empty() ? part.detail : part.text) + part.arguments;
            }
            if (part.function && with_parameters) out += type.parameters + type.qualifiers;
        }
        return out;
    }

    std::string full(const std::vector<Part>& parts, Type type)
    {
        const auto name = qualified(parts, type, true);
        if (parts.front().role == Role::Conversion) type.left = type.right = {};
        return declare(type, name);
    }

    std::string_view text_;
    std::size_t at_ = 0, spent_ = 0, depth_ = 0;
    std::vector<std::string_view> earlier_;
    std::vector<Part> class_;
    bool generated_ = false;
};

} // namespace

std::optional<WatcomName> read_watcom_name(std::string_view raw)
{
    if (!raw.starts_with("W?")) return std::nullopt;
    try {
        return Reader(raw.substr(2)).whole();
    } catch (const Failure&) {
        return std::nullopt;
    }
}

} // namespace diffzilla::gui
