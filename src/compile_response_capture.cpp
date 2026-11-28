#include "compile_response_capture.hpp"
#include "legacy_compiler_path.hpp"
#include "process_environment.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <functional>
#include <set>
#include <stdexcept>
#include <utility>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
namespace diffzilla::build
{
struct ResponseCaptureData {
    explicit ResponseCaptureData(CommandProposal proposal) : source(std::move(proposal)) {}
    CommandProposal source;
    LegacyResponseProfile profile = LegacyResponseProfile::Vc5;
    unsigned codepage = 1251;
    std::vector<CapturedResponseFile> files;
    std::vector<ResponseOccurrence> occurrences;
    std::vector<ExpandedOption> options;
    std::string fingerprint;
};
ResponseCapture::ResponseCapture(std::shared_ptr<const ResponseCaptureData> data) : data_(std::move(data)) {}
const CommandProposal& ResponseCapture::source() const noexcept { return data_->source; }
LegacyResponseProfile ResponseCapture::profile() const noexcept { return data_->profile; }
unsigned ResponseCapture::codepage() const noexcept { return data_->codepage; }
std::span<const CapturedResponseFile> ResponseCapture::files() const noexcept { return data_->files; }
std::span<const ResponseOccurrence> ResponseCapture::occurrences() const noexcept { return data_->occurrences; }
std::span<const ExpandedOption> ResponseCapture::options() const noexcept { return data_->options; }
const std::string& ResponseCapture::fingerprint() const noexcept { return data_->fingerprint; }
namespace
{
void need(bool value, const char* message)
{
    if (!value)
        throw std::invalid_argument(message);
}
#ifdef _WIN32
namespace fs = std::filesystem;
struct Lease {
    HANDLE value = INVALID_HANDLE_VALUE;
    explicit Lease(HANDLE handle) : value(handle) {}
    ~Lease()
    {
        if (value != INVALID_HANDLE_VALUE)
            CloseHandle(value);
    }
    Lease(const Lease&) = delete;
    Lease& operator=(const Lease&) = delete;
    Lease(Lease&& other) noexcept : value(std::exchange(other.value, INVALID_HANDLE_VALUE)) {}
};
std::string capture_fingerprint(const ResponseCaptureData* data, const NativeTaskControl* control)
{
    detail::Sha256 hash;
    const auto frame = [&](std::string_view value) {
        hash.update(std::to_string(value.size()));
        hash.update(":");
        hash.update(value);
    };
    const auto number = [&](std::size_t value) { frame(std::to_string(value)); };
    const auto path_frame = [&](const fs::path& path) {
        const auto bytes = std::as_bytes(std::span(path.native()));
        number(bytes.size());
        hash.update(bytes);
    };
    frame("diffzilla-legacy-response-capture-windows-v1");
    frame(data->source.configuration_key());
    number(static_cast<std::size_t>(data->profile));
    number(data->codepage);
    number(data->files.size());
    for (const auto& file : data->files) {
        detail::task_checkpoint(control);
        path_frame(file.physical_path);
        frame(file.physical_identity);
        number(file.bytes.size());
        frame(file.sha256);
    }
    const auto source_frame = [&](const OptionSource& source) {
        number(static_cast<std::size_t>(source.origin));
        number(source.index);
        number(source.begin);
        number(source.end);
        number(source.line);
    };
    number(data->occurrences.size());
    for (const auto& occurrence : data->occurrences) {
        number(occurrence.file);
        source_frame(occurrence.source);
        path_frame(occurrence.requested_path);
    }
    number(data->options.size());
    for (const auto& option : data->options) {
        detail::task_checkpoint(control);
        frame(option.value);
        source_frame(option.source);
    }
    return hash.finish();
}
std::string narrow(std::wstring_view text, unsigned codepage)
{
    if (text.empty())
        return {};
    BOOL substituted = FALSE;
    const auto size = WideCharToMultiByte(codepage, WC_NO_BEST_FIT_CHARS, text.data(), static_cast<int>(text.size()),
                                          nullptr, 0, nullptr, &substituted);
    need(size > 0 && !substituted, "The code page read from the environment cannot represent some compiler options");
    std::string result(static_cast<std::size_t>(size), '\0');
    need(WideCharToMultiByte(codepage, WC_NO_BEST_FIT_CHARS, text.data(), static_cast<int>(text.size()), result.data(),
                             size, nullptr, &substituted) == size &&
             !substituted,
         "Cannot encode compiler options using the code page read from the environment");
    return result;
}
bool option_name(std::wstring_view entry, std::wstring_view name)
{
    if (entry.size() <= name.size() || entry[name.size()] != L'=')
        return false;
    for (std::size_t i = 0; i < name.size(); ++i) {
        auto c = entry[i];
        if (c >= L'a' && c <= L'z')
            c -= L'a' - L'A';
        if (c != name[i])
            return false;
    }
    return true;
}
#endif
} // namespace
ResponseCapture capture_legacy_msvc_responses(const CommandProposal& input, LegacyResponseProfile profile,
                                              unsigned codepage, ResponseCaptureLimits limits,
                                              const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto proposal = input; // Retain immutable command before callbacks.
    need(profile == LegacyResponseProfile::Vc5 || profile == LegacyResponseProfile::Vc6,
         "Unknown legacy response profile");
    const ResponseCaptureLimits maximum;
    need(limits.files <= maximum.files && limits.occurrences <= maximum.occurrences && limits.depth <= maximum.depth &&
             limits.options <= maximum.options && limits.file_bytes <= maximum.file_bytes &&
             limits.input_bytes <= maximum.input_bytes && limits.retained_bytes <= maximum.retained_bytes,
         "Response file limits can only be lowered");
    const auto& command = proposal.specification().process;
    need(!command.environment.inherit && command.working_directory,
         "Reading response files requires the working folder and the full local environment");
#ifdef _WIN32
    need(codepage == 1251 && GetACP() == codepage, "This response adapter requires the observed Windows ACP 1251");
    need(legacy_msvc_drive_absolute(*command.working_directory),
         "The working folder for response files must be on a supported local drive");
    detail::ProcessEnvironment effective;
    const auto frozen = detail::freeze_process_environment(command.environment, effective,
                                                           control ? control->stop_token : std::stop_token{});
    detail::task_checkpoint(control);
    need(!frozen, "Cannot record the selected compiler environment for reading response files");
    std::size_t retained = 0, input_bytes = 0;
    const auto charge = [&](std::size_t amount) {
        need(amount <= limits.retained_bytes && retained <= limits.retained_bytes - amount,
             "Reading response files exceeded the memory limit");
        retained += amount;
    };
    charge(sizeof(ResponseCaptureData) + effective.snapshot->encoded().size() + proposal.configuration_key().size());
    auto data = std::make_shared<ResponseCaptureData>(proposal);
    data->profile = profile;
    data->codepage = codepage;
    std::vector<Lease> leases;
    std::vector<std::vector<LegacyOptionWord>> parsed;
    std::vector<std::size_t> active;
    const auto read_file = [&](const fs::path& path) {
        detail::task_checkpoint(control);
        Lease lease(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
        need(lease.value != INVALID_HANDLE_VALUE, "Cannot open a regular response file for reading");
        BY_HANDLE_FILE_INFORMATION info{};
        need(GetFileType(lease.value) == FILE_TYPE_DISK && GetFileInformationByHandle(lease.value, &info) &&
                 !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY),
             "The response input is not a regular disk file");
        need((info.nFileIndexHigh || info.nFileIndexLow) &&
                 !(info.nFileIndexHigh==0xFFFFFFFFu && info.nFileIndexLow==0xFFFFFFFFu),
             "Response filesystem has no unique classic file identity");
        const auto identity = std::to_string(info.dwVolumeSerialNumber) + ":" + std::to_string(info.nFileIndexHigh) +
                              ":" + std::to_string(info.nFileIndexLow);
        for (std::size_t i = 0; i < data->files.size(); ++i)
            if (data->files[i].physical_identity == identity)
                return i;
        need(data->files.size() < limits.files, "Too many response files");
        const auto size = (std::uint64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
        need(size <= limits.file_bytes && size <= limits.input_bytes - input_bytes,
             "Response files exceeded the input byte limit");
        const auto count = GetFinalPathNameByHandleW(lease.value, nullptr, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        need(count > 0 && count <= 32768, "Cannot identify the response file that was read");
        std::wstring final_path(count, L'\0');
        const auto used =
            GetFinalPathNameByHandleW(lease.value, final_path.data(), count, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        need(used > 0 && used < count, "Cannot identify the response file that was read");
        final_path.resize(used);
        charge(2 * sizeof(CapturedResponseFile) + 2 * sizeof(Lease) + 2 * sizeof(std::vector<LegacyOptionWord>) +
               4 * final_path.size() + identity.size() * 2 + static_cast<std::size_t>(size) * 2 + 256);
        CapturedResponseFile file;
        file.physical_path = fs::path(std::move(final_path));
        file.physical_identity = identity;
        file.bytes.resize(static_cast<std::size_t>(size));
        detail::Sha256 hash;
        for (std::size_t at = 0; at < file.bytes.size();) {
            detail::task_checkpoint(control);
            const auto amount = static_cast<DWORD>((std::min)(file.bytes.size() - at, std::size_t(65536)));
            DWORD got = 0;
            need(ReadFile(lease.value, file.bytes.data() + at, amount, &got, nullptr) && got == amount,
                 "Cannot read complete response file");
            hash.update(std::string_view(file.bytes).substr(at, got));
            at += got;
        }
        char extra{};
        DWORD got = 0;
        need(ReadFile(lease.value, &extra, 1, &got, nullptr) && got == 0, "The response file changed while it was being read");
        file.sha256 = hash.finish();
        input_bytes += file.bytes.size();
        ResponseLexLimits lex_limits;
        lex_limits.retained_bytes = (std::min)(lex_limits.retained_bytes, limits.retained_bytes - retained);
        auto words = lex_legacy_msvc_options(file.bytes, LegacyOptionSource::ResponseFile, lex_limits, control);
        charge(2 * words.size() * sizeof(LegacyOptionWord));
        for (const auto& word : words)
            charge(word.value.size() * 2 + 32);
        data->files.push_back(std::move(file));
        parsed.push_back(std::move(words));
        leases.push_back(std::move(lease));
        detail::task_progress(control, "compile-response-capture", data->files.size());
        return data->files.size() - 1;
    };
    std::function<void(const std::string&, OptionSource)> expand;
    expand = [&](const std::string& word, OptionSource source) {
        detail::task_checkpoint(control);
        if (!word.starts_with('@')) {
            need(data->options.size() < limits.options, "Response files exceeded the expanded option limit");
            charge(2 * sizeof(ExpandedOption) + word.size() * 2 + 32);
            data->options.push_back({word, source});
            return;
        }
        need(active.size() < limits.depth && data->occurrences.size() < limits.occurrences,
             "Response files exceeded the nesting or occurrence limit");
        auto path = legacy_msvc_compiler_path(std::string_view(word).substr(1), *command.working_directory, codepage,
                                              control ? control->stop_token : std::stop_token{});
        charge(2 * sizeof(ResponseOccurrence) + path.native().size() * 4 + 32);
        const auto file = read_file(path);
        need(std::find(active.begin(), active.end(), file) == active.end(),
             "Response graph contains a physical file cycle");
        const auto occurrence = data->occurrences.size();
        data->occurrences.push_back({file, source, std::move(path)});
        active.push_back(file);
        // parsed may grow when a child is opened. Copy each word before the
        // recursive call; do not keep a vector/reference across expansion.
        for (std::size_t i = 0; i < parsed[file].size(); ++i) {
            charge(sizeof(LegacyOptionWord) + parsed[file][i].value.size() * 2 + 32);
            const auto token = parsed[file][i];
            expand(token.value, {OptionOrigin::ResponseFile, occurrence, token.begin, token.end, token.line});
        }
        active.pop_back();
    };
    const auto environment = [&](std::wstring_view key, OptionOrigin origin) {
        for (const auto& entry : effective.snapshot->entries()) {
            if (!option_name(entry, key))
                continue;
            const auto text = narrow(std::wstring_view(entry).substr(key.size() + 1), codepage);
            for (const auto& word : lex_legacy_msvc_options(text, LegacyOptionSource::Environment, {}, control))
                expand(word.value, {origin, 0, word.begin, word.end, word.line});
        }
    };
    detail::task_progress(control, "compile-response-capture", 0);
    environment(L"CL", OptionOrigin::PrefixEnvironment);
    for (std::size_t i = 0; i < command.arguments.size(); ++i) {
        const auto word = narrow(command.arguments[i].native(), codepage);
        expand(word, {OptionOrigin::CommandLine, i, 0, word.size(), 1});
    }
    environment(L"_CL_", OptionOrigin::SuffixEnvironment);
    data->fingerprint = capture_fingerprint(data.get(), control);
    detail::task_progress(control, "compile-response-capture", data->files.size(), data->files.size());
    return ResponseCapture(std::move(data));
#else
    (void)proposal;
    (void)codepage;
    (void)control;
    throw std::invalid_argument("Reading legacy response files requires the Windows compiler path and encoding adapter");
#endif
}
} // namespace diffzilla::build
