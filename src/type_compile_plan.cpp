#include "type_compile_plan.hpp"
#include "legacy_compiler_path.hpp"
#include "process_environment.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <stdexcept>

namespace diffzilla::build
{
struct TypeCompilePlanData {
    ResponseCapture capture;
    CommandProposal command;
    std::filesystem::path directory;
    CompileResourceInventory inventory;
    std::string fingerprint;
    std::size_t retained = 0;
};
TypeCompilePlan::TypeCompilePlan(std::shared_ptr<const TypeCompilePlanData> data) : data_(std::move(data)) {}
const ResponseCapture& TypeCompilePlan::capture() const noexcept { return data_->capture; }
const CommandProposal& TypeCompilePlan::command() const noexcept { return data_->command; }
const std::filesystem::path& TypeCompilePlan::directory() const noexcept { return data_->directory; }
const CompileResourceInventory& TypeCompilePlan::inventory() const noexcept { return data_->inventory; }
const std::string& TypeCompilePlan::fingerprint() const noexcept { return data_->fingerprint; }
std::size_t TypeCompilePlan::retained_bytes() const noexcept { return data_->retained; }
namespace
{
void need(bool valid, const char* problem)
{
    if (!valid)
        throw std::invalid_argument(problem);
}
std::string ascii(const std::filesystem::path& path)
{
    std::string text;
    for (const auto c : path.native()) {
        need(c >= 32 && c < 127, "Type-build paths require the observed ASCII path subset");
        text.push_back(static_cast<char>(c));
    }
    return text;
}
std::string key(const std::filesystem::path& path)
{
    auto text = ascii(path);
    for (auto& c : text) {
        if (c == '\\')
            c = '/';
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    }
    while (text.size() > 3 && text.back() == '/')
        text.pop_back();
    return text;
}
bool within(std::string_view child, std::string_view parent)
{
    return child == parent ||
           (child.size() > parent.size() && child.starts_with(parent) && child[parent.size()] == '/');
}
bool output_option(std::string_view word)
{
    return word.starts_with("/Fo") || word.starts_with("/Fd") || word.starts_with("/Fp") || word.starts_with("/Fa") ||
           word.starts_with("/FR") || word.starts_with("/Fr");
}
bool rewritten_environment(const detail::ProcessString& name)
{
    auto upper = name;
    for (auto& c : upper)
        if (c >= 'a' && c <= 'z')
            c = static_cast<detail::ProcessString::value_type>(c - 'a' + 'A');
    return upper == std::filesystem::path("CL").native() || upper == std::filesystem::path("_CL_").native() ||
           upper == std::filesystem::path("TEMP").native() || upper == std::filesystem::path("TMP").native();
}
} // namespace

TypeCompilePlan plan_legacy_type_compile(const ResponseCapture& public_capture, std::filesystem::path root,
                                         TypeCompilePlanLimits limits, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto capture = public_capture;
    need(limits.retained_bytes <= 64 * 1024 * 1024, "The type build memory limit cannot exceed 64 MiB");
    std::size_t used = sizeof(TypeCompilePlanData) + 1024;
    const auto charge = [&](std::size_t bytes) {
        need(used <= limits.retained_bytes && bytes <= limits.retained_bytes - used,
             "Type-build plan memory limit exceeded");
        used += bytes;
    };
    charge(0);
    need(capture.codepage() == 1251, "The type build requires compiler options encoded in Windows-1251");
    need(legacy_msvc_drive_absolute(root) && root.native().size() <= 8000,
         "Use a full Windows path on a local drive, at most 8,000 characters");
    for (const auto& part : root.relative_path()) {
        const auto text = ascii(part);
        need(!text.empty() && text != "." && text != ".." && text.back() != '.' && text.back() != ' ',
             "Type-build root contains ambiguous path components");
    }
    (void)ascii(root);
    charge(capture.source().configuration_key().size() * 2 + root.native().size() * 4);
    CompileInventoryLimits inventory_limits;
    inventory_limits.retained_bytes = limits.retained_bytes - used;
    const auto original = inventory_legacy_compile_resources(capture, inventory_limits, control);
    charge(original.retained_bytes());
    need(original.options_supported(), "Type-build command has unsupported or ambiguous compiler options");
    // A PCH group compiles in one command: a /Yu unit becomes /Yc with the same
    // header, so its precompiled header is rebuilt from this unit, with this
    // unit's options, into the private directory. /YX only caches and is dropped.
    const auto pch = original.pch_mode();
    need(pch != CompilePchMode::Unclear, "The type build cannot use automatic PCH and a specified PCH file together");
    const auto sources = std::ranges::count_if(original.resources(),
                                               [](const auto& r) { return r.kind == CompileResourceKind::Source; });
    need(sources == 1, "Type-build plan requires exactly one source");
    for (const auto& r : original.resources()) {
        detail::task_checkpoint(control);
        need(r.kind != CompileResourceKind::Preprocessed, "Type builds require an object-producing compile");
    }
    need(std::ranges::any_of(original.resources(), [](const auto& r) { return r.kind == CompileResourceKind::Object; }),
         "Type builds require an object-producing compile");
    for (const auto& o : original.options())
        need(o.value != "/Gi" && o.value != "/Gm", "Incremental/minimal rebuild needs a separate type-build adapter");
    auto specification = capture.source().specification();
    need(specification.process.working_directory.has_value(), "The recorded compiler command has no working folder");
    const auto cwd = *specification.process.working_directory;
    auto directory = root / ("types-v1-" + capture.fingerprint());
    directory =
        legacy_msvc_compiler_path(ascii(directory), cwd, 1251, control ? control->stop_token : std::stop_token{});
    const auto private_key = key(directory);
    for (const auto& r : original.resources()) {
        detail::task_checkpoint(control);
        const auto path =
            legacy_msvc_compiler_path(r.path, cwd, 1251, control ? control->stop_token : std::stop_token{});
        const auto real_key = key(path);
        need(!within(real_key, private_key) && !within(private_key, real_key),
             "Type-build directory overlaps an original named resource");
    }
    std::vector<ExpandedOption> words;
    charge(2 * (capture.options().size() + 6) * sizeof(ExpandedOption));
    for (const auto& word : capture.options()) {
        detail::task_checkpoint(control);
        need(std::ranges::all_of(word.value, [](unsigned char c) { return c >= 32 && c < 127; }),
             "Type-build option encoding needs another adapter");
        if (output_option(word.value)) {
            const auto prefix = word.value.substr(0, 3);
            const auto filename = prefix == "/Fo"   ? "types.obj"
                                  : prefix == "/Fd" ? "types.pdb"
                                  : prefix == "/Fp" ? "types.pch"
                                  : prefix == "/Fa" ? "types.asm"
                                                    : "types.sbr";
            auto value = prefix + ascii(directory / filename);
            charge(value.size() * 2 + 32);
            words.push_back({std::move(value), word.source});
            continue;
        }
        if (word.value == "/Zi" || word.value == "/Zd" || word.value == "/Z7" || word.value.starts_with("/YX"))
            continue;
        if (word.value.starts_with("/Yu")) {
            auto value = "/Yc" + word.value.substr(3);
            charge(value.size() * 2 + 32);
            words.push_back({std::move(value), word.source});
            continue;
        }
        charge(word.value.size() * 2 + 32);
        words.push_back(word);
    }
    const auto append = [&](std::string word) {
        charge(word.size() * 2 + sizeof(ExpandedOption) * 2);
        words.push_back({std::move(word), {OptionOrigin::CommandLine, words.size(), 0, 0, 1}});
    };
    append("/Z7");
    append("/Fo" + ascii(directory / "types.obj"));
    append("/Fd" + ascii(directory / "types.pdb"));
    append("/Fp" + ascii(directory / "types.pch"));
    inventory_limits.retained_bytes = limits.retained_bytes - used;
    const auto rewritten = inventory_legacy_compile_options(words, capture.profile(), inventory_limits, control);
    charge(rewritten.retained_bytes());
    const auto expected = pch == CompilePchMode::Create || pch == CompilePchMode::Use ? CompilePchMode::Create
                                                                                      : CompilePchMode::None;
    need(rewritten.options_supported() && rewritten.pch_mode() == expected,
         "Rewritten type-build options are not covered by the observed adapter");
    for (const auto& r : rewritten.resources()) {
        if (r.access == CompileResourceAccess::Read)
            continue;
        const auto output =
            legacy_msvc_compiler_path(r.path, cwd, 1251, control ? control->stop_token : std::stop_token{});
        need(within(key(output), private_key), "Rewritten type-build output escaped its directory");
    }
    specification.process.arguments.clear();
    for (const auto& word : words)
        specification.process.arguments.emplace_back(word.value);
    // Capture already sealed the complete environment. Clear both option
    // variables after flattening so their options cannot be applied twice.
    auto& environment = specification.process.environment;
    need(!environment.inherit, "Type-build plan cannot consult an inherited environment");
    std::erase_if(environment.variables, [](const auto& v) { return rewritten_environment(v.name); });
    environment.variables.push_back({std::filesystem::path("CL").native(), std::nullopt});
    environment.variables.push_back({std::filesystem::path("_CL_").native(), std::nullopt});
    // Scratch files belong to the type workspace as well. Never borrow the
    // real build's temporary directories for an isolated compile.
    environment.variables.push_back({std::filesystem::path("TEMP").native(), directory.native()});
    environment.variables.push_back({std::filesystem::path("TMP").native(), directory.native()});
    detail::ProcessEnvironment frozen;
    const auto problem =
        detail::freeze_process_environment(environment, frozen, control ? control->stop_token : std::stop_token{});
    need(!problem, "Cannot seal the type-build child environment");
    specification.process.environment = std::move(frozen);
    detail::task_progress(control, "type-build-plan", 1, 1);
    auto proposal = propose_command(std::move(specification), control ? control->stop_token : std::stop_token{});
    charge(proposal.configuration_key().size() * 2);
    detail::Sha256 hash;
    hash.update("legacy-type-build-plan/v2");
    hash.update(capture.fingerprint());
    hash.update(proposal.fingerprint());
    auto data = std::make_shared<TypeCompilePlanData>(
        TypeCompilePlanData{capture, std::move(proposal), std::move(directory), rewritten, hash.finish(), used});
    return TypeCompilePlan(std::move(data));
}
} // namespace diffzilla::build
