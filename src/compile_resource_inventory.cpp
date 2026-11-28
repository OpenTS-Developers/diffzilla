#include "compile_resource_inventory.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <array>
#include <stdexcept>

namespace diffzilla::build
{
struct CompileResourceInventoryData {
    LegacyResponseProfile profile = LegacyResponseProfile::Vc5;
    CompilePchMode pch = CompilePchMode::None;
    bool supported = true, truncated = false;
    std::vector<ExpandedOption> options;
    std::vector<CompileResource> resources;
    std::vector<CompileResourceDiagnostic> diagnostics;
    std::string fingerprint;
    std::size_t retained = sizeof(CompileResourceInventoryData);
};
CompileResourceInventory::CompileResourceInventory(std::shared_ptr<const CompileResourceInventoryData> data)
    : data_(std::move(data))
{
}
LegacyResponseProfile CompileResourceInventory::profile() const noexcept { return data_->profile; }
CompilePchMode CompileResourceInventory::pch_mode() const noexcept { return data_->pch; }
bool CompileResourceInventory::options_supported() const noexcept { return data_->supported; }
bool CompileResourceInventory::diagnostics_truncated() const noexcept { return data_->truncated; }
std::span<const CompileResource> CompileResourceInventory::resources() const noexcept { return data_->resources; }
std::span<const CompileResourceDiagnostic> CompileResourceInventory::diagnostics() const noexcept
{
    return data_->diagnostics;
}
std::span<const ExpandedOption> CompileResourceInventory::options() const noexcept { return data_->options; }
const std::string& CompileResourceInventory::input_fingerprint() const noexcept { return data_->fingerprint; }
std::size_t CompileResourceInventory::retained_bytes() const noexcept { return data_->retained; }
namespace
{
void need(bool value, const char* message)
{
    if (!value)
        throw std::invalid_argument(message);
}
bool separator(char c) { return c == '/' || c == '\\'; }
std::string_view leaf(std::string_view path)
{
    const auto slash = path.find_last_of("/\\");
    return path.substr(slash == path.npos ? 0 : slash + 1);
}
struct Arg {
    std::string_view value;
    std::size_t at;
};
struct Source {
    Arg arg;
    std::string_view stem;
    bool cpp;
};
struct Analysis {
    CompileResourceInventoryData& data;
    CompileInventoryLimits limits;
    const NativeTaskControl* control;
    void charge(std::size_t n)
    {
        need(n <= limits.retained_bytes && data.retained <= limits.retained_bytes - n,
             "The compiler resource inventory reached its memory limit");
        data.retained += n;
    }
    void issue(std::optional<std::size_t> at, const char* message)
    {
        data.supported = false;
        if (data.diagnostics.size() >= limits.diagnostics) {
            data.truncated = true;
            return;
        }
        const auto size = std::char_traits<char>::length(message);
        charge(4 * sizeof(CompileResourceDiagnostic) + 2 * size + 32);
        data.diagnostics.push_back({at, message});
    }
    bool path(Arg arg)
    {
        const auto text = arg.value;
        if (text.empty() || text.size() > 16384 ||
            std::ranges::any_of(text, [](unsigned char c) { return c < 32 || c >= 127; }) ||
            text.find_first_of("\"<>|?*") != text.npos) {
            issue(arg.at, "This compiler path spelling is outside the observed ASCII path subset");
            return false;
        }
        if (separator(text.front()) ||
            (text.find(':') != text.npos &&
             !(text.size() > 3 && ((text[0] >= 'a' && text[0] <= 'z') || (text[0] >= 'A' && text[0] <= 'Z')) &&
               text[1] == ':' && separator(text[2]) && text.find(':', 2) == text.npos))) {
            issue(arg.at, "Compiler root/drive-relative or device paths need a separate path adapter");
            return false;
        }
        std::size_t at = text.size() > 2 && text[1] == ':' ? 3 : 0;
        while (at < text.size()) {
            const auto end = text.find_first_of("/\\", at);
            auto part = text.substr(at, end == text.npos ? text.size() - at : end - at);
            if (part.empty() || (part != "." && part != ".." && (part.back() == '.' || part.back() == ' '))) {
                issue(arg.at, "Ambiguous DOS path components need separate handling");
                return false;
            }
            const auto dot = part.find('.');
            part = part.substr(0, dot);
            std::array<char, 4> name{};
            if (part.size() <= name.size()) {
                for (std::size_t i = 0; i < part.size(); ++i)
                    name[i] = part[i] >= 'a' && part[i] <= 'z' ? static_cast<char>(part[i] - 'a' + 'A') : part[i];
                const std::string_view upper(name.data(), part.size());
                if (upper == "CON" || upper == "PRN" || upper == "AUX" || upper == "NUL" ||
                    (upper.size() == 4 && (upper.starts_with("COM") || upper.starts_with("LPT")) && upper[3] >= '1' &&
                     upper[3] <= '9')) {
                    issue(arg.at, "DOS device names do not refer to regular compiler files");
                    return false;
                }
            }
            if (end == text.npos)
                break;
            at = end + 1;
        }
        return true;
    }
    void emit(CompileResourceKind kind, CompileResourceAccess access, std::string name, std::size_t option,
              std::optional<std::size_t> source = {})
    {
        detail::task_checkpoint(control);
        if (name.size() > 16384) {
            issue(option, "Derived compiler path exceeds the supported path-byte limit");
            return;
        }
        need(data.resources.size() < limits.resources, "Compiler resource inventory resource budget exceeded");
        charge(4 * sizeof(CompileResource) + 2 * name.size() + 32);
        data.resources.push_back({kind, access, std::move(name), option, source});
    }
    std::optional<std::string> output(const std::optional<Arg>& arg, std::string_view fallback,
                                      std::string_view extension, bool append_missing = false)
    {
        if (!arg)
            return std::string(fallback);
        if (!path(*arg))
            return {};
        const auto text = arg->value;
        if (separator(text.back()))
            return std::string(text) + std::string(fallback);
        const auto name = leaf(text);
        if (name.ends_with(extension))
            return std::string(text);
        if (append_missing && name.find('.') == name.npos)
            return std::string(text) + std::string(extension);
        issue(arg->at, "The naming rules do not cover the supplied output suffix");
        return {};
    }
};
void hash_number(detail::Sha256& hash, std::uint64_t n)
{
    char bytes[8];
    for (unsigned i = 0; i < 8; ++i)
        bytes[i] = static_cast<char>((n >> (8 * i)) & 255);
    hash.update({bytes, 8});
}
} // namespace
CompileResourceInventory inventory_legacy_compile_options(std::span<const ExpandedOption> input,
                                                          LegacyResponseProfile profile,
                                                          CompileInventoryLimits requested,
                                                          const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(profile == LegacyResponseProfile::Vc5 || profile == LegacyResponseProfile::Vc6,
         "Unknown compiler resource profile");
    const CompileInventoryLimits defaults;
    CompileInventoryLimits limits;
    limits.options = (std::min)(requested.options, defaults.options);
    limits.input_bytes = (std::min)(requested.input_bytes, defaults.input_bytes);
    limits.resources = (std::min)(requested.resources, defaults.resources);
    limits.diagnostics = (std::min)(requested.diagnostics, defaults.diagnostics);
    limits.retained_bytes = (std::min)(requested.retained_bytes, defaults.retained_bytes);
    need(input.size() <= limits.options, "Compiler resource inventory option budget exceeded");
    auto data = std::make_shared<CompileResourceInventoryData>();
    data->profile = profile;
    Analysis a{*data, limits, control};
    a.charge(256); // shared ownership and retained fingerprint storage
    a.charge(2 * input.size() * sizeof(ExpandedOption));
    std::size_t bytes = 0;
    for (const auto& word : input) {
        detail::task_checkpoint(control);
        need(word.value.size() <= 1024 * 1024 && word.value.size() <= limits.input_bytes &&
                 bytes <= limits.input_bytes - word.value.size(),
             "Compiler resource inventory input-byte budget exceeded");
        need(word.value.find('\0') == word.value.npos && word.source.end >= word.source.begin && word.source.line > 0 &&
                 static_cast<unsigned>(word.source.origin) <= 3,
             "Malformed expanded compiler option");
        bytes += word.value.size();
        a.charge(2 * word.value.size() + 32);
    }
    data->options.assign(input.begin(), input.end());
    detail::task_progress(control, "compile-resource-inventory", 0, data->options.size());
    detail::Sha256 hash;
    hash.update("legacy-compile-resource-inputs/v1");
    hash_number(hash, static_cast<unsigned>(profile));
    hash_number(hash, data->options.size());
    for (const auto& word : data->options) {
        detail::task_checkpoint(control);
        hash_number(hash, word.value.size());
        hash.update(word.value);
        for (const auto n :
             {static_cast<std::uint64_t>(word.source.origin), std::uint64_t(word.source.index),
              std::uint64_t(word.source.begin), std::uint64_t(word.source.end), std::uint64_t(word.source.line)})
            hash_number(hash, n);
    }
    data->fingerprint = hash.finish();
    std::vector<Source> sources;
    std::optional<Arg> fo, fp, fd, fa, browse, yc, yu, yx;
    bool compile_only = false, zi = false, z7 = false, zd = false, gi = false, gm = false, listing = false;
    bool preprocess_file = false, preprocess_stdout = false, syntax_only = false;
    std::size_t zi_at = 0, gi_at = 0, gm_at = 0, preprocess_at = 0;
    const auto select = [&](std::optional<Arg>& field, Arg value, bool repeated_observed = false) {
        if (field && field->value != value.value && !repeated_observed)
            a.issue(value.at, "Conflicting repeated options need an observed precedence rule");
        field = value;
    };
    for (std::size_t i = 0; i < data->options.size(); ++i) {
        detail::task_checkpoint(control);
        const std::string_view word = data->options[i].value;
        const auto arg = [&](std::size_t prefix) { return Arg{word.substr(prefix), i}; };
        if (word == "/c")
            compile_only = true;
        else if (word == "/Zi") {
            zi = true;
            zi_at = i;
        } else if (word == "/Z7")
            z7 = true;
        else if (word == "/Zd")
            zd = true;
        else if (word == "/Gi") {
            gi = true;
            gi_at = i;
        } else if (word == "/Gm") {
            gm = true;
            gm_at = i;
        } else if (word == "/P") {
            preprocess_file = true;
            preprocess_at = i;
        } else if (word == "/E")
            preprocess_stdout = true;
        else if (word == "/Zs")
            syntax_only = true;
        else if (word.starts_with("/Fo"))
            select(fo, arg(3), true);
        else if (word.starts_with("/Fp"))
            select(fp, arg(3), true);
        else if (word.starts_with("/Fd"))
            select(fd, arg(3), true);
        else if (word.starts_with("/Fa")) {
            listing = true;
            select(fa, arg(3));
        } else if (word == "/FA" || word == "/FAs")
            listing = true;
        else if (word.starts_with("/FR") || word.starts_with("/Fr"))
            select(browse, arg(3));
        else if (word.starts_with("/Yc"))
            select(yc, arg(3));
        else if (word.starts_with("/Yu"))
            select(yu, arg(3));
        else if (word.starts_with("/YX"))
            select(yx, arg(3));
        else if (word.starts_with("/FI")) {
            if (a.path(arg(3)))
                a.emit(CompileResourceKind::ForcedInclude, CompileResourceAccess::Read, std::string(word.substr(3)), i);
        } else if (word == "/nologo" || word == "/Od" || word == "/O1" || word == "/O2" || word == "/Zl" ||
                   word == "/W0" || word == "/W1" || word == "/W2" || word == "/W3" || word == "/W4" || word == "/Gy" ||
                   word == "/GX" || word == "/GR" ||
                   (word.size() > 2 && (word.starts_with("/D") || word.starts_with("/U") || word.starts_with("/I")))) {
        } else if (!word.empty() && word.front() != '/' && word.front() != '-' && word.front() != '@') {
            const auto name = leaf(word);
            const bool cpp = name.ends_with(".cpp");
            if (a.path(arg(0)) && (cpp || name.ends_with(".c"))) {
                const auto stem = name.substr(0, name.size() - (cpp ? 4 : 2));
                if (stem.empty())
                    a.issue(i, "A source filename needs a nonempty basename");
                else {
                    a.charge(4 * sizeof(Source));
                    sources.push_back({arg(0), stem, cpp});
                    a.emit(CompileResourceKind::Source, CompileResourceAccess::Read, std::string(word), i, i);
                }
            } else
                a.issue(i, "This source or linker input form is outside the observed subset");
        } else if (word == "/Y-")
            a.issue(i, "CL11/12 ignores /Y-; it does not disable a preceding or following PCH option");
        else
            a.issue(i, "Unrecognized compiler option; writable outputs may be incomplete");
        if ((i & 127) == 0)
            detail::task_progress(control, "compile-resource-inventory", i, data->options.size());
    }
    for (const auto& option : {fo, fp, fd, fa, yc, yu})
        if (option)
            (void)a.path(*option);
    if (yx && !yx->value.empty())
        (void)a.path(*yx);
    if (browse && !browse->value.empty())
        (void)a.path(*browse);
    if (!compile_only)
        a.issue({}, "Use a compile-only command. The inventory does not cover implicit linking");
    if (sources.empty())
        a.issue({}, "No supported source input was identified");
    if ((zi ? 1 : 0) + (z7 ? 1 : 0) + (zd ? 1 : 0) > 1)
        a.issue({}, "Mixed debug modes need an observed precedence rule");
    if (yc && yu && yc->value != yu->value)
        a.issue(yu->at, "Different create/use PCH header markers are not covered");
    if (yx && (yc || yu)) {
        data->pch = CompilePchMode::Unclear;
        a.issue(yx->at, "The inventory does not support mixing automatic and manually selected PCH modes");
    } else if (yc)
        data->pch = CompilePchMode::Create;
    else if (yu)
        data->pch = CompilePchMode::Use;
    else if (yx)
        data->pch = CompilePchMode::Automatic;
    if ((yc && yc->value.empty()) || (yu && yu->value.empty()))
        a.issue({}, "The inventory does not support empty PCH header markers");
    const auto mode_count = unsigned(preprocess_file) + unsigned(preprocess_stdout) + unsigned(syntax_only);
    if (mode_count > 1)
        a.issue({}, "Mixed preprocessing/syntax modes need an observed precedence rule");
    const bool plain = mode_count == 0;
    if (!plain && (zi || z7 || zd || gi || gm || listing || browse || data->pch != CompilePchMode::None))
        a.issue({}, "Auxiliary outputs with preprocessing/syntax-only modes are not covered");
    const bool all_cpp = !sources.empty() && std::ranges::all_of(sources, [](const auto& s) { return s.cpp; });
    if ((gi || gm) && !all_cpp)
        a.issue({}, "Incremental/minimal-rebuild resource behavior is covered for C++ sources only");
    if (gm && !zi)
        a.issue({}, "Minimal rebuild without /Zi is not covered");
    if (gi && zi && !gm)
        a.issue({}, "Incremental debug mode without minimal rebuild is not covered");
    if (sources.size() > 1 && (data->pch != CompilePchMode::None || zi || gi || gm || browse || listing))
        a.issue({}, "Multi-source auxiliary-output behavior is not covered");
    if (sources.size() > 1 && fo && !fo->value.empty() && !separator(fo->value.back()))
        a.issue(fo->at, "A single /Fo file is rejected for multiple sources");
    const std::string_view stem = profile == LegacyResponseProfile::Vc5 ? "vc50" : "vc60";
    for (const auto& source : sources) {
        detail::task_checkpoint(control);
        const auto default_name = [&](std::string_view ext) { return std::string(source.stem) + std::string(ext); };
        const auto emit_output = [&](CompileResourceKind kind, const std::optional<Arg>& option, std::string_view ext) {
            const auto name = a.output(option, default_name(ext), ext);
            if (name)
                a.emit(kind, CompileResourceAccess::Write, *name, option ? option->at : source.arg.at, source.arg.at);
        };
        if (plain) {
            emit_output(CompileResourceKind::Object, fo, ".obj");
            if (browse) {
                if (browse->value.empty())
                    a.emit(CompileResourceKind::Browse, CompileResourceAccess::Write, default_name(".sbr"), browse->at,
                           source.arg.at);
                else
                    emit_output(CompileResourceKind::Browse, browse, ".sbr");
            }
            if (listing) {
                if (!fa)
                    a.issue({}, "The default assembly-listing output has not been verified");
                else
                    emit_output(CompileResourceKind::Listing, fa, ".asm");
            }
        } else if (preprocess_file)
            a.emit(CompileResourceKind::Preprocessed, CompileResourceAccess::Write, default_name(".i"), preprocess_at,
                   source.arg.at);
    }
    if (plain && data->pch != CompilePchMode::None) {
        std::optional<std::string> name;
        const auto header = yc ? yc : yu;
        if (fp)
            name = a.output(fp, std::string(stem) + ".pch", ".pch", true);
        else if (data->pch == CompilePchMode::Automatic)
            name = std::string(stem) + ".pch";
        else if (header && a.path(*header) && header->value.find_first_of("/\\") == header->value.npos &&
                 header->value.ends_with(".h") && header->value.size() > 2)
            name = std::string(header->value.substr(0, header->value.size() - 2)) + ".pch";
        else
            a.issue({}, "This default named-header PCH path has not been verified");
        if (name) {
            const auto access = data->pch == CompilePchMode::Use      ? CompileResourceAccess::Read
                                : data->pch == CompilePchMode::Create ? CompileResourceAccess::Write
                                                                      : CompileResourceAccess::ReadWrite;
            const auto origin = fp ? fp->at : yc ? yc->at : yu ? yu->at : yx->at;
            a.emit(CompileResourceKind::Pch, access, *name, origin);
        }
    }
    const bool idb = gm || (gi && profile == LegacyResponseProfile::Vc5);
    if (plain && (zi || idb)) {
        const auto name = a.output(fd, std::string(stem) + ".pdb", ".pdb", true);
        if (name) {
            if (zi)
                a.emit(CompileResourceKind::Pdb, CompileResourceAccess::ReadWrite, *name, fd ? fd->at : zi_at);
            if (idb)
                a.emit(CompileResourceKind::Idb, CompileResourceAccess::ReadWrite,
                       name->substr(0, name->size() - 4) + ".idb",
                       fd   ? fd->at
                       : gm ? gm_at
                            : gi_at);
        }
    }
    detail::task_progress(control, "compile-resource-inventory", data->options.size(), data->options.size());
    return CompileResourceInventory(std::move(data));
}
CompileResourceInventory inventory_legacy_compile_resources(const ResponseCapture& input, CompileInventoryLimits limits,
                                                            const NativeTaskControl* control)
{
    const auto capture = input;
    need(capture.codepage() == 1251, "Compiler resource inventory requires its observed ACP1251 profile");
    return inventory_legacy_compile_options(capture.options(), capture.profile(), limits, control);
}
} // namespace diffzilla::build
