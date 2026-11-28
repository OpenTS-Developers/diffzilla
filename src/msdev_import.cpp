#include "msdev_import.hpp"
#include "recorded_build.hpp"

#include <algorithm>
#include <cctype>
#include <map>
#include <optional>
#include <regex>
#include <set>
#include <stdexcept>

namespace diffzilla::detail
{
namespace
{
[[noreturn]] void refuse(std::size_t line, const std::string& why)
{
    throw std::runtime_error("line " + std::to_string(line) + ": " + why);
}
std::string lower(std::string text)
{
    std::ranges::transform(text, text.begin(), [](unsigned char c) { return char(std::tolower(c)); });
    return text;
}
std::string trim(std::string_view text)
{
    const auto begin = text.find_first_not_of(" \t");
    if (begin == std::string_view::npos)
        return {};
    return std::string(text.substr(begin, text.find_last_not_of(" \t") - begin + 1));
}
std::string unquote(std::string text)
{
    if (text.size() >= 2 && text.front() == '"' && text.back() == '"')
        return text.substr(1, text.size() - 2);
    return text;
}
// Physical lines joined at a trailing backslash, each with its first line number.
std::vector<std::pair<std::size_t, std::string>> logical_lines(std::string_view text)
{
    std::vector<std::pair<std::size_t, std::string>> out;
    std::size_t number = 0, start = 0;
    std::optional<std::pair<std::size_t, std::string>> pending;
    while (start <= text.size()) {
        auto end = text.find('\n', start);
        if (end == std::string_view::npos)
            end = text.size();
        std::string line(text.substr(start, end - start));
        ++number;
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (pending) {
            pending->second += " " + line;
        } else
            pending = std::pair{number, line};
        const auto& joined = pending->second;
        if (!joined.empty() && joined.back() == '\\') {
            pending->second.pop_back();
        } else {
            out.push_back(std::move(*pending));
            pending.reset();
        }
        if (end == text.size())
            break;
        start = end + 1;
    }
    if (pending)
        out.push_back(std::move(*pending));
    return out;
}
std::string extension(std::string_view source)
{
    const auto file = std::filesystem::path(std::u8string(source.begin(), source.end())).extension().u8string();
    return lower(std::string(file.begin(), file.end()));
}
bool compiled(std::string_view source)
{
    const auto e = extension(source);
    return e == ".c" || e == ".cpp" || e == ".cxx";
}
std::string stem(std::string_view source)
{
    const auto file = std::filesystem::path(std::u8string(source.begin(), source.end())).stem().u8string();
    return std::string(file.begin(), file.end());
}
std::string utf8(const std::filesystem::path& path)
{
    const auto text = path.u8string();
    return std::string(text.begin(), text.end());
}
// The intermediate directory as MSDEV's exported makefiles spell it.
std::string directory_prefix(std::string directory)
{
    if (directory.empty())
        return ".\\";
    const bool rooted = directory.front() == '.' || directory.front() == '\\' || directory.front() == '/' ||
                        (directory.size() > 1 && directory[1] == ':');
    if (!rooted)
        directory = ".\\" + directory;
    if (directory.back() != '\\' && directory.back() != '/')
        directory += '\\';
    return directory;
}
std::string output_of(const std::vector<std::string>& arguments, const std::string& prefix, std::string_view source)
{
    for (const auto& a : arguments)
        if (a.starts_with("/Fo") && a.size() > 3 && a.back() != '\\' && a.back() != '/')
            return a.substr(3);
    return prefix + stem(source) + ".obj";
}

// One compiler option with its separate argument, if it takes one.
using Unit = std::vector<std::string>;
bool separate(const std::string& option)
{
    return option == "/D" || option == "/U" || option == "/I" || option == "/FI";
}
std::vector<Unit> units(std::string_view text, std::size_t line)
{
    const auto tokens = split_msvc_arguments(text);
    std::vector<Unit> out;
    for (std::size_t n = 0; n < tokens.size(); ++n) {
        const auto& token = tokens[n];
        if (token.size() < 2 || token[0] != '/')
            refuse(line, "unexpected compiler argument \"" + token + "\"");
        Unit unit{token};
        if (separate(token)) {
            if (n + 1 == tokens.size())
                refuse(line, token + " has no argument");
            unit.push_back(tokens[++n]);
        }
        out.push_back(std::move(unit));
    }
    return out;
}
// The option a SUBTRACT line names: the switch without its attached argument.
std::string name(const Unit& unit)
{
    const auto& t = unit[0];
    if (unit.size() == 2) {
        if (t == "/D" || t == "/U")
            return t + ":" + unit[1].substr(0, unit[1].find('='));
        return t + ":" + lower(unit[1]);
    }
    for (const char* prefix : {"/Yc", "/Yu", "/YX", "/Fp", "/Fo", "/Fd", "/FR", "/Fr", "/Fa", "/FA", "/Fe", "/FI",
                               "/Zm", "/Zp"})
        if (t.starts_with(prefix))
            return prefix;
    if (t.starts_with("/D") || t.starts_with("/U"))
        return t.substr(0, 2) + ":" + t.substr(2, t.find('=') - 2);
    if (t.starts_with("/I"))
        return "/I:" + lower(unquote(t.substr(2)));
    return t;
}
// Options that replace one another, such as /O1 and /O2.
std::string family(const Unit& unit)
{
    auto n = name(unit);
    if (n.size() > 2 && n.back() == '-')
        n.pop_back();
    static const std::map<std::string, std::string> families{
        {"/W0", "/W"},   {"/W1", "/W"},    {"/W2", "/W"},    {"/W3", "/W"},    {"/W4", "/W"},    {"/O1", "/O"},
        {"/O2", "/O"},   {"/Od", "/O"},    {"/Ox", "/O"},    {"/ML", "/M"},    {"/MT", "/M"},    {"/MD", "/M"},
        {"/MLd", "/M"},  {"/MTd", "/M"},   {"/MDd", "/M"},   {"/Zi", "/Z"},    {"/Z7", "/Z"},    {"/ZI", "/Z"},
        {"/Zd", "/Z"},   {"/G3", "/Gcpu"}, {"/G4", "/Gcpu"}, {"/G5", "/Gcpu"}, {"/G6", "/Gcpu"}, {"/GB", "/Gcpu"},
        {"/Gd", "/Gcc"}, {"/Gr", "/Gcc"},  {"/Gz", "/Gcc"},  {"/Yc", "/Y"},    {"/Yu", "/Y"},    {"/YX", "/Y"},
        {"/FR", "/FR"},  {"/Fr", "/FR"},   {"/Ob0", "/Ob"},  {"/Ob1", "/Ob"},  {"/Ob2", "/Ob"}};
    const auto found = families.find(n);
    return found == families.end() ? n : found->second;
}
bool pch(const Unit& unit) { return family(unit) == "/Y"; }
std::size_t tail(const std::vector<Unit>& options)
{
    // New options go before the closing /FD and /c, where MSDEV writes them.
    for (std::size_t n = 0; n < options.size(); ++n)
        if (options[n][0] == "/FD" || options[n][0] == "/c")
            return n;
    return options.size();
}
void subtract(std::vector<Unit>& options, const std::vector<Unit>& removed)
{
    for (const auto& r : removed)
        std::erase_if(options, [&](const Unit& u) { return name(u) == name(r); });
}
void add(std::vector<Unit>& options, const std::vector<Unit>& added)
{
    for (const auto& a : added) {
        const auto key = family(a);
        const auto at = std::ranges::find_if(options, [&](const Unit& u) { return family(u) == key; });
        if (at == options.end()) {
            options.insert(options.begin() + static_cast<std::ptrdiff_t>(tail(options)), a);
            continue;
        }
        *at = a;
        const auto index = at - options.begin();
        for (auto n = options.size(); n-- > static_cast<std::size_t>(index) + 1;)
            if (family(options[n]) == key)
                options.erase(options.begin() + static_cast<std::ptrdiff_t>(n));
    }
}
// The switches MSDEV adds on the command line: output directories for objects,
// the program database and browse files, and the precompiled header file.
std::vector<std::string> finish(std::vector<Unit> options, const std::string& prefix, const std::string& project)
{
    for (auto& u : options)
        if (u.size() == 1 && (u[0] == "/FR" || u[0] == "/Fr"))
            u[0] += prefix;
    const auto has = [&](const char* option) {
        return std::ranges::any_of(options, [&](const Unit& u) { return u[0].starts_with(option); });
    };
    if (!has("/Fp"))
        if (const auto at = std::ranges::find_if(options, pch); at != options.end())
            options.insert(at, Unit{"/Fp" + prefix + project + ".pch"});
    std::vector<Unit> outputs;
    if (!has("/Fo"))
        outputs.push_back({"/Fo" + prefix});
    if (!has("/Fd"))
        outputs.push_back({"/Fd" + prefix});
    options.insert(options.begin() + static_cast<std::ptrdiff_t>(tail(options)), outputs.begin(), outputs.end());
    std::vector<std::string> out;
    for (const auto& u : options)
        out.insert(out.end(), u.begin(), u.end());
    return out;
}
bool same_name(std::string_view a, std::string_view b)
{
    return a.size() == b.size() && std::ranges::equal(a, b, [](unsigned char x, unsigned char y) {
               return std::tolower(x) == std::tolower(y);
           });
}
// Developer Studio names configurations without regard to case, and keeps the
// active one in the workspace options, not in the project's CFG= line, which
// is often stale. A name the caller gives must exist; a stale default selects
// the first declared configuration, as Developer Studio does without options.
void declared(MsdevImport& out, std::string_view configuration, const std::string& fallback)
{
    const auto wanted = configuration.empty() ? std::string_view(fallback) : configuration;
    for (const auto& c : out.configurations)
        if (same_name(c, wanted)) {
            out.configuration = c;
            return;
        }
    if (configuration.empty() && !out.configurations.empty()) {
        out.configuration = out.configurations.front();
        out.configuration_note = fallback.empty()
                                     ? "The file has no default configuration; the first one was selected"
                                     : "The default configuration \"" + fallback +
                                           "\" is not declared; the first one was selected";
        return;
    }
    std::string known;
    for (const auto& c : out.configurations)
        known += (known.empty() ? "" : ", ") + ("\"" + c + "\"");
    throw std::runtime_error("Unknown configuration \"" + std::string(wanted) + "\"; the file declares " +
                             (known.empty() ? std::string("none") : known));
}
nlohmann::json record(const std::filesystem::path& directory, const std::string& tool, std::vector<std::string> arguments,
                      const std::string& source, const std::string& prefix)
{
    const auto output = output_of(arguments, prefix, source);
    arguments.insert(arguments.begin(), tool);
    arguments.push_back(source);
    return {{"directory", utf8(directory)}, {"file", source}, {"output", output}, {"arguments", arguments}};
}
const std::regex configuration_message(R"re(^!MESSAGE "([^"]+)" \(based on .*\)\s*$)re");
} // namespace

MsdevImport import_dsp(std::string_view text, std::string_view configuration, const std::filesystem::path& directory)
{
    MsdevImport out;
    const auto lines = logical_lines(text);
    std::string fallback;
    for (const auto& [number, line] : lines) {
        std::smatch m;
        if (std::regex_match(line, m, configuration_message))
            out.configurations.push_back(m[1]);
        else if (line.starts_with("CFG=") && fallback.empty())
            fallback = trim(line.substr(4));
    }
    declared(out, configuration, fallback);

    struct File {
        std::size_t line = 0;
        std::string source;
        bool excluded = false, custom = false;
        std::optional<std::string> intermediate;
        std::vector<std::vector<Unit>> add, subtract;
    };
    struct Level {
        bool active, taken;
    };
    std::vector<Level> levels;
    const auto active = [&] { return std::ranges::all_of(levels, &Level::active); };
    std::string tool = "cl.exe", project_intermediate;
    std::optional<std::vector<Unit>> project;
    std::vector<File> files;
    std::optional<File> file;
    enum class Block { None, Custom, Special } block = Block::None;
    bool target = false;
    const std::regex condition(R"re(^!(IF|ELSEIF)\s+"\$\(CFG\)"\s*==\s*"([^"]*)"\s*$)re");
    const std::regex property(R"re(^# PROP (\w+) (.*)$)re");
    const std::regex tool_line(R"re(^# (ADD|SUBTRACT) (BASE )?(\w+)(?: (.*))?$)re");
    for (const auto& [number, raw] : lines) {
        const auto line = trim(raw);
        if (block != Block::None) {
            if ((block == Block::Custom && line.starts_with("# End Custom Build")) ||
                (block == Block::Special && line.starts_with("# End Special Build Tool")))
                block = Block::None;
            continue;
        }
        if (line.empty())
            continue;
        std::smatch m;
        if (line.starts_with("!")) {
            if (std::regex_match(line, m, condition)) {
                const bool selected = m[2] == out.configuration;
                if (m[1] == "IF")
                    levels.push_back({selected, selected});
                else {
                    if (levels.empty())
                        refuse(number, "!ELSEIF without !IF");
                    levels.back().active = selected && !levels.back().taken;
                    levels.back().taken = levels.back().taken || selected;
                }
            } else if (line == "!ELSE") {
                if (levels.empty())
                    refuse(number, "!ELSE without !IF");
                levels.back().active = !levels.back().taken;
                levels.back().taken = true;
            } else if (line.starts_with("!ENDIF")) {
                if (levels.empty())
                    refuse(number, "!ENDIF without !IF");
                levels.pop_back();
            } else if (!line.starts_with("!MESSAGE"))
                refuse(number, "unsupported preprocessor line \"" + line + "\"");
            continue;
        }
        if (line.starts_with("# Begin Source File")) {
            if (file)
                refuse(number, "nested source file");
            file = File{number};
            continue;
        }
        if (line.starts_with("# End Source File")) {
            if (!file)
                refuse(number, "source file end without a beginning");
            if (file->source.empty())
                refuse(file->line, "source file without SOURCE=");
            files.push_back(std::move(*file));
            file.reset();
            continue;
        }
        if (line.starts_with("# Begin Custom Build")) {
            if (file && active())
                file->custom = true;
            block = Block::Custom;
            continue;
        }
        if (line.starts_with("# Begin Special Build Tool")) {
            block = Block::Special;
            continue;
        }
        if (std::regex_match(line, m, property)) {
            if (!active() || line.starts_with("# PROP BASE "))
                continue;
            const auto key = m[1].str();
            const auto value = unquote(trim(m[2].str()));
            if (file) {
                if (key == "Exclude_From_Build")
                    file->excluded = value != "0";
                else if (key == "Ignore_Default_Tool")
                    file->custom = file->custom || value != "0";
                else if (key == "Intermediate_Dir")
                    file->intermediate = value;
            } else if (key == "Intermediate_Dir")
                project_intermediate = value;
            continue;
        }
        if (std::regex_match(line, m, tool_line)) {
            if (!active() || m[2].matched || m[3] != "CPP")
                continue;
            auto parsed = units(m[4].str(), number);
            if (m[1] == "ADD") {
                if (file)
                    file->add.push_back(std::move(parsed));
                else
                    project = std::move(parsed);
            } else if (file)
                file->subtract.push_back(std::move(parsed));
            else if (project)
                subtract(*project, parsed);
            continue;
        }
        if (line.starts_with("# ")) {
            static constexpr const char* known[] = {"# Microsoft Developer Studio",
                                                    "# ** DO NOT EDIT **",
                                                    "# TARGTYPE ",
                                                    "# Begin Project",
                                                    "# End Project",
                                                    "# Begin Group ",
                                                    "# End Group",
                                                    "# Name "};
            if (line.starts_with("# Microsoft Developer Studio Project File - Name=")) {
                const auto begin = line.find('"'), end = line.find('"', begin + 1);
                if (begin != std::string::npos && end != std::string::npos)
                    out.project = line.substr(begin + 1, end - begin - 1);
            } else if (line.starts_with("# Begin Target"))
                target = true;
            else if (line.starts_with("# End Target"))
                target = false;
            else if (std::ranges::none_of(known, [&](const char* k) { return line.starts_with(k); }))
                refuse(number, "unsupported project line \"" + line + "\"");
            continue;
        }
        if (line.starts_with("SOURCE=")) {
            if (!file)
                refuse(number, "SOURCE= outside a source file");
            file->source = unquote(trim(line.substr(7)));
            continue;
        }
        const auto equals = line.find('=');
        if (equals != std::string::npos && equals > 0 &&
            std::all_of(line.begin(), line.begin() + static_cast<std::ptrdiff_t>(equals),
                        [](unsigned char c) { return std::isalnum(c) || c == '_'; })) {
            // Tool names and macros. Only the compiler's name matters here.
            if (!file && !target && line.substr(0, equals) == "CPP")
                tool = trim(line.substr(equals + 1));
            continue;
        }
        refuse(number, "unsupported line \"" + line + "\"");
    }
    if (!levels.empty())
        throw std::runtime_error("unterminated !IF");
    if (file)
        throw std::runtime_error("unterminated source file");
    if (!project)
        throw std::runtime_error("Configuration \"" + out.configuration + "\" has no compiler options (# ADD CPP)");
    if (out.project.empty())
        throw std::runtime_error("The file lists no project");
    for (const auto& f : files) {
        const auto skip = [&](const char* reason) {
            out.skipped.push_back({{"file", f.source}, {"reason", reason}});
        };
        if (extension(f.source) == ".rc") {
            if (!f.excluded)
                skip("resource compiler step; not a compile record");
            continue;
        }
        if (!compiled(f.source))
            continue;
        if (f.excluded) {
            skip("excluded from this configuration");
            continue;
        }
        if (f.custom) {
            skip("custom build step");
            continue;
        }
        auto options = *project;
        for (std::size_t n = 0; n < std::max(f.add.size(), f.subtract.size()); ++n) {
            if (n < f.add.size())
                add(options, f.add[n]);
            if (n < f.subtract.size()) {
                for (const auto& r : f.subtract[n])
                    for (const auto& a : f.add.size() > n ? f.add[n] : std::vector<Unit>{})
                        if (name(a) == name(r))
                            refuse(f.line, "a source both adds and subtracts " + r[0]);
                subtract(options, f.subtract[n]);
            }
        }
        const auto prefix = directory_prefix(f.intermediate.value_or(project_intermediate));
        out.compile_commands.push_back(record(directory, tool, finish(std::move(options), prefix, out.project), f.source, prefix));
    }
    return out;
}

MsdevImport import_exported_makefile(std::string_view text, std::string_view configuration,
                                     const std::filesystem::path& directory)
{
    MsdevImport out;
    const auto lines = logical_lines(text);
    std::string fallback;
    for (const auto& [number, line] : lines) {
        std::smatch m;
        if (std::regex_match(line, m, configuration_message))
            out.configurations.push_back(m[1]);
        else if (line.starts_with("CFG=") && fallback.empty())
            fallback = trim(line.substr(4));
    }
    declared(out, configuration, fallback);

    // A condition is true, false, or unknown when it tests anything but CFG.
    enum class Truth { False, True, Unknown };
    const auto evaluate = [&](std::string expression) {
        const std::regex term(R"re(^\s*"\$\((\w+)\)"\s*(==|!=)\s*"([^"]*)"\s*)re");
        std::optional<bool> value;
        std::string joiner;
        while (true) {
            std::smatch m;
            if (!std::regex_search(expression, m, term))
                return Truth::Unknown;
            if (m[1] != "CFG")
                return Truth::Unknown;
            const bool t = (m[3] == out.configuration) == (m[2] == "==");
            value = !value ? t : joiner == "&&" ? (*value && t) : (*value || t);
            expression = trim(m.suffix().str());
            if (expression.empty())
                return *value ? Truth::True : Truth::False;
            if (expression.starts_with("&&") || expression.starts_with("||")) {
                if (!joiner.empty() && joiner != expression.substr(0, 2))
                    return Truth::Unknown;
                joiner = expression.substr(0, 2);
                expression = expression.substr(2);
            } else
                return Truth::Unknown;
        }
    };
    struct Level {
        Truth active;
        bool taken;
    };
    std::vector<Level> levels;
    const auto state = [&] {
        Truth t = Truth::True;
        for (const auto& l : levels)
            if (l.active == Truth::False)
                return Truth::False;
            else if (l.active == Truth::Unknown)
                t = Truth::Unknown;
        return t;
    };
    std::map<std::string, std::string> macros;
    struct File {
        std::size_t line;
        std::string source;
        std::optional<std::string> switches;
    };
    std::vector<File> files;
    bool inline_file = false;
    const std::regex assignment(R"re(^([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$)re");
    static const std::set<std::string> relevant{"CPP", "CPP_PROJ", "CPP_SWITCHES", "INTDIR", "OUTDIR", "SOURCE",
                                                "LINK32_OBJS", "LIB32_OBJS"};
    for (const auto& [number, raw] : lines) {
        if (inline_file) {
            if (trim(raw).starts_with("<<"))
                inline_file = false;
            continue;
        }
        if (raw.find("@<<") != std::string::npos) {
            inline_file = true;
            continue;
        }
        const auto line = trim(raw);
        if (line.starts_with("!")) {
            const auto word = line.substr(1, line.find_first_of(" \t") - 1);
            const auto rest = line.size() > word.size() + 1 ? line.substr(word.size() + 1) : std::string{};
            if (word == "IF") {
                const auto t = evaluate(rest);
                levels.push_back({t, t == Truth::True});
            } else if (word == "ELSEIF") {
                if (levels.empty())
                    refuse(number, "!ELSEIF without !IF");
                auto& l = levels.back();
                const auto t = evaluate(rest);
                l.active = l.taken ? Truth::False : t;
                l.taken = l.taken || t == Truth::True;
            } else if (word == "ELSE") {
                if (levels.empty())
                    refuse(number, "!ELSE without !IF");
                auto& l = levels.back();
                l.active = l.taken ? Truth::False : l.active == Truth::Unknown ? Truth::Unknown : Truth::True;
                l.taken = true;
            } else if (word == "ENDIF") {
                if (levels.empty())
                    refuse(number, "!ENDIF without !IF");
                levels.pop_back();
            } else if (word != "MESSAGE" && word != "ERROR")
                refuse(number, "unsupported preprocessor line \"" + line + "\"");
            continue;
        }
        std::smatch m;
        if (raw.empty() || raw[0] == ' ' || raw[0] == '\t' || raw[0] == '#' || !std::regex_match(raw, m, assignment))
            continue;
        const auto key = m[1].str();
        if (!relevant.contains(key))
            continue;
        const auto now = state();
        if (now == Truth::False)
            continue;
        if (now == Truth::Unknown)
            refuse(number, key + " is set under a condition on something other than CFG");
        const auto value = trim(m[2].str());
        if (key == "SOURCE") {
            if (value.find("$(") == std::string::npos)
                files.push_back({number, unquote(value), std::nullopt});
        } else if (key == "CPP_SWITCHES") {
            if (files.empty())
                refuse(number, "CPP_SWITCHES before any SOURCE");
            files.back().switches = value;
        } else
            macros[key] = value;
    }
    if (!levels.empty())
        throw std::runtime_error("unterminated !IF");
    const auto expand = [&](std::string value, std::size_t line) {
        for (std::size_t at; (at = value.find("$(")) != std::string::npos;) {
            const auto end = value.find(')', at);
            const auto key = end == std::string::npos ? std::string{} : value.substr(at + 2, end - at - 2);
            if (key != "INTDIR" && key != "OUTDIR")
                refuse(line, "unsupported macro in compiler switches: " + value.substr(at, end - at + 1));
            if (!macros.contains(key))
                refuse(line, "$(" + key + ") is not set for this configuration");
            value.replace(at, end - at + 1, macros.at(key));
        }
        return value;
    };
    if (!macros.contains("CPP_PROJ"))
        throw std::runtime_error("Configuration \"" + out.configuration + "\" has no CPP_PROJ");
    std::set<std::string> objects;
    for (const char* list : {"LINK32_OBJS", "LIB32_OBJS"})
        if (macros.contains(list))
            for (const auto& item : split_msvc_arguments(macros.at(list))) {
                const auto file = std::filesystem::path(std::u8string(item.begin(), item.end())).filename().u8string();
                objects.insert(lower(std::string(file.begin(), file.end())));
            }
    if (objects.empty())
        throw std::runtime_error("Configuration \"" + out.configuration + "\" lists no objects (LINK32_OBJS or LIB32_OBJS)");
    const auto prefix = directory_prefix(macros.contains("INTDIR") ? macros.at("INTDIR") : std::string{});
    const auto tool = macros.contains("CPP") ? macros.at("CPP") : std::string("cl.exe");
    for (const auto& f : files) {
        if (extension(f.source) == ".rc") {
            out.skipped.push_back({{"file", f.source}, {"reason", "resource compiler step; not a compile record"}});
            continue;
        }
        if (!compiled(f.source))
            continue;
        if (!objects.contains(lower(stem(f.source) + ".obj"))) {
            out.skipped.push_back({{"file", f.source}, {"reason", "not built by this configuration"}});
            continue;
        }
        const auto switches = expand(f.switches.value_or(macros.at("CPP_PROJ")), f.line);
        out.compile_commands.push_back(record(directory, tool, split_msvc_arguments(switches), f.source, prefix));
    }
    out.project = out.configuration.substr(0, out.configuration.find(" - "));
    return out;
}
} // namespace diffzilla::detail
