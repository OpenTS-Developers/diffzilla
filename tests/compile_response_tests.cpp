#include "../src/compile_responses.hpp"
#include "json.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <stdexcept>
#include "test_case.hpp"

namespace
{
using namespace diffzilla;
using namespace diffzilla::build;
using Source = LegacyOptionSource;
using ::diffzilla::test::require;
template <class F> void refuses(F function)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        function();
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error("Invalid legacy option input was accepted");
}
std::vector<std::string> words(std::string_view text, Source kind = Source::ResponseFile)
{
    std::vector<std::string> result;
    for (const auto& word : lex_legacy_msvc_options(text, kind))
        result.push_back(word.value);
    return result;
}
std::string quote(std::string_view input)
{
    std::string result = "\"";
    std::size_t slashes = 0;
    for (char c : input) {
        if (c == '\\') {
            ++slashes;
            continue;
        }
        result.append(c == '"' ? slashes * 2 + 1 : slashes, '\\');
        slashes = 0;
        result.push_back(c);
    }
    result.append(slashes * 2, '\\');
    result += '"';
    return result;
}
void tests()
{
    require(words(R"(/DVALUE=11 "/DTEXT=\"two words\"" @child.rsp)") ==
                std::vector<std::string>{"/DVALUE=11", "/DTEXT=\"two words\"", "@child.rsp"},
            "Macro quote grouping changed");
    require(words(R"(/DTOKEN="alpha""beta")") == std::vector<std::string>{"/DTOKEN=alpha\"beta"},
            "Doubled quote did not retain its literal quote");
    require(words("\"\" a") == std::vector<std::string>{"", "a"}, "Empty quoted word disappeared");
    require(words("\"alpha\r\nbeta\"") == std::vector<std::string>{"alpha", "beta"},
            "Response quote state crossed a physical line");
    require(words("\"alpha\r\nbeta\"", Source::Environment) == std::vector<std::string>{"alpha\r\nbeta"},
            "Environment options were treated as text-file lines");
    require(words("\"alpha\rbeta\"") == std::vector<std::string>{"alpha\rbeta"}, "Lone CR was normalized");
    require(words("\"alpha\r") == std::vector<std::string>{"alpha\r"}, "Trailing lone CR was stripped");
    std::string zero = "one";
    zero.push_back(0);
    zero += " @ignored.rsp\ntwo";
    require(words(zero) == std::vector<std::string>{"one", "two"}, "NUL did not truncate only its physical line");
    refuses([&] { (void)words(zero, Source::Environment); });
    std::string eof = "one";
    eof.push_back(26);
    eof += " @ignored.rsp\ntwo";
    require(words(eof) == std::vector<std::string>{"one"}, "DOS EOF did not stop the response file");
    require(words("# @file.rsp %NAME%") == std::vector<std::string>{"#", "@file.rsp", "%NAME%"},
            "Lexer invented comments or environment expansion");
    const std::string bom = "\xef\xbb\xbf/DVALUE=11";
    require(words(bom) == std::vector<std::string>{bom}, "BOM was silently stripped or transcoded");
    const auto spans = lex_legacy_msvc_options("a\r\n\"b c\"\n\nd", Source::ResponseFile);
    require(spans.size() == 3 && spans[0].line == 1 && spans[1].begin == 3 && spans[1].end == 8 && spans[1].line == 2 &&
                spans[2].line == 4,
            "Source byte ranges or physical line numbers changed");
    auto limits = ResponseLexLimits{};
    limits.words = 1;
    refuses([&] { (void)lex_legacy_msvc_options("a b", Source::ResponseFile, limits); });
    limits = {};
    limits.input_bytes = 2;
    refuses([&] { (void)lex_legacy_msvc_options("abc", Source::ResponseFile, limits); });
    limits = {};
    limits.retained_bytes = 0;
    refuses([&] { (void)lex_legacy_msvc_options("a", Source::ResponseFile, limits); });
    limits = {};
    limits.input_bytes = 8 * 1024 * 1024 + 1;
    refuses([&] { (void)lex_legacy_msvc_options("a", Source::ResponseFile, limits); });
    refuses([&] { (void)lex_legacy_msvc_options("a", static_cast<Source>(255)); });
    std::string mutable_text = "a \"b c\"";
    NativeTaskControl control;
    control.progress = [&](const auto&) { mutable_text.clear(); };
    require(lex_legacy_msvc_options(mutable_text, Source::ResponseFile, {}, &control).size() == 2 &&
                mutable_text.empty(),
            "Progress callback changed borrowed input");
    std::stop_source stop;
    control.stop_token = stop.get_token();
    control.progress = [&](const auto&) { stop.request_stop(); };
    bool cancelled = false;
    try {
        (void)lex_legacy_msvc_options("a", Source::ResponseFile, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    require(cancelled, "Cancellation from progress was ignored");
    std::mt19937 random(0x525350);
    const std::string alphabet = "ab \\\"\t\r\n";
    for (unsigned n = 0; n < 2000; ++n) {
        std::vector<std::string> expected;
        std::string input;
        for (unsigned w = 0, count = 1 + random() % 8; w < count; ++w) {
            std::string word;
            for (unsigned c = 0, size = random() % 40; c < size; ++c)
                word += alphabet[random() % alphabet.size()];
            if (!input.empty())
                input += ' ';
            input += quote(word);
            expected.push_back(std::move(word));
        }
        require(words(input, Source::Environment) == expected, "Encoded option words did not round trip");
    }
    // Thousands of short lines must not rescan the rest of the file for NUL.
    std::string many;
    for (unsigned n = 0; n < 60000; ++n)
        many += "a\n";
    require(lex_legacy_msvc_options(many, Source::ResponseFile).size() == 60000, "Large line set was truncated");
}
std::string hex(std::string_view data)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    for (unsigned char c : data) {
        result += digits[c >> 4];
        result += digits[c & 15];
    }
    return result;
}
} // namespace
#ifdef _WIN32
int wmain(int argc, wchar_t** argv)
#else
int main(int argc, char** argv)
#endif
{
    if (!::diffzilla::test::runner_arguments(argc, argv)) {
        try {
            if (argc == 4 && std::filesystem::path(argv[1]) == "--lex-file") {
                std::ifstream input(std::filesystem::path(argv[2]), std::ios::binary | std::ios::ate);
                require(bool(input), "Cannot read lexer fixture");
                const auto size = input.tellg();
                require(size >= 0 && size <= 8 * 1024 * 1024, "Lexer fixture size exceeded");
                std::string bytes(static_cast<std::size_t>(size), '\0');
                input.seekg(0);
                require(bool(input.read(bytes.data(), static_cast<std::streamsize>(bytes.size()))),
                        "Incomplete lexer fixture");
                const auto kind = std::filesystem::path(argv[3]);
                require(kind == "response" || kind == "environment", "Unknown lexer kind");
                auto result = nlohmann::json::array();
                for (const auto& word :
                     lex_legacy_msvc_options(bytes, kind == "response" ? Source::ResponseFile : Source::Environment))
                    result.push_back(
                        {{"hex", hex(word.value)}, {"begin", word.begin}, {"end", word.end}, {"line", word.line}});
                std::cout << result.dump() << '\n';
                return 0;
            }
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"tests", tests},
    });
}
