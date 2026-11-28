#include "process_environment.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <type_traits>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
extern char** environ;
#endif
namespace diffzilla::detail
{
struct ProcessEnvironmentAccess {
    static auto make(std::vector<ProcessString> entries, std::string encoded)
    {
        return std::shared_ptr<const CapturedProcessEnvironment>(
            new CapturedProcessEnvironment(std::move(entries), std::move(encoded)));
    }
};
namespace
{
using View = std::basic_string_view<ProcessString::value_type>;
constexpr auto equal = static_cast<ProcessString::value_type>('=');
struct EnvironmentFailure {
};
struct NativeLess {
    bool operator()(View left, View right) const
    {
#ifdef _WIN32
        const auto result = CompareStringOrdinal(left.data(), static_cast<int>(left.size()), right.data(),
                                                 static_cast<int>(right.size()), TRUE);
        if (!result)
            throw EnvironmentFailure{};
        return result == CSTR_LESS_THAN;
#else
        return left < right;
#endif
    }
};
using Values = std::map<ProcessString, ProcessString, NativeLess>;
ProcessResult error(ProcessStatus status, const char* message)
{
    ProcessResult out;
    out.status = status;
    out.message = message;
    return out;
}
bool has_nul(View value) { return value.find(ProcessString::value_type{}) != View::npos; }
bool charge(std::size_t& total, std::size_t value)
{
    if (value > process_environment_characters - total)
        return false;
    total += value;
    return true;
}
std::optional<ProcessResult> cancelled(std::stop_token stop)
{
    if (stop.stop_requested())
        return error(ProcessStatus::Cancelled, "Process cancelled before environment preparation");
    return {};
}
std::optional<ProcessResult> inherited(Values& values, std::stop_token stop)
{
    std::size_t total = 1, count = 0;
    const auto add = [&](View entry) -> std::optional<ProcessResult> {
        if (auto stopped = cancelled(stop))
            return stopped;
        if (++count > process_environment_variables || !charge(total, entry.size() + 1))
            return error(ProcessStatus::InvalidInput, "Inherited process environment exceeds the supported budget");
        const auto split = entry.find(equal,
#ifdef _WIN32
                                      entry.starts_with(equal) ? 1 : 0
#else
                                      0
#endif
        );
        if (split == View::npos || !split)
            return error(ProcessStatus::InvalidInput, "Inherited process environment has a malformed entry");
        if (!values.emplace(ProcessString(entry.substr(0, split)), ProcessString(entry.substr(split + 1))).second)
            return error(ProcessStatus::InvalidInput, "Cannot override an ambiguous inherited process environment");
        return {};
    };
#ifdef _WIN32
    struct Block {
        wchar_t* data = GetEnvironmentStringsW();
        ~Block()
        {
            if (data)
                FreeEnvironmentStringsW(data);
        }
    } block;
    if (!block.data)
        return error(ProcessStatus::Failed, "Cannot read the inherited process environment");
    for (const auto* at = block.data; *at;) {
        std::size_t length = 0;
        while (at[length]) {
            if (length >= process_environment_characters - total)
                return error(ProcessStatus::InvalidInput, "Inherited process environment exceeds the supported budget");
            if ((length & 4095) == 0)
                if (auto stopped = cancelled(stop))
                    return stopped;
            ++length;
        }
        if (auto failed = add(View(at, length)))
            return failed;
        at += length + 1;
    }
#else
    if (environ)
        for (auto at = environ; *at; ++at) {
            std::size_t length = 0;
            while ((*at)[length]) {
                if (length >= process_environment_characters - total)
                    return error(ProcessStatus::InvalidInput,
                                 "Inherited process environment exceeds the supported budget");
                if ((length & 4095) == 0)
                    if (auto stopped = cancelled(stop))
                        return stopped;
                ++length;
            }
            if (auto failed = add(View(*at, length)))
                return failed;
        }
#endif
    return {};
}
// All maps contain complete native name/value pairs; Windows special entries
// come only from an OS capture or a validated, sealed native snapshot.
std::optional<ProcessResult> resolve(const ProcessEnvironment& input, Values& values, std::stop_token stop)
{
    if (auto stopped = cancelled(stop))
        return stopped;
    if (input.snapshot && input.inherit)
        return error(ProcessStatus::InvalidInput, "Choose either a recorded or inherited process environment");
    if (input.variables.size() > process_environment_variables)
        return error(ProcessStatus::InvalidInput, "Process environment variable budget exceeded");
    std::set<View, NativeLess> proposed;
    std::size_t total = 1;
    for (const auto& variable : input.variables) {
        if (auto stopped = cancelled(stop))
            return stopped;
        if (variable.name.empty() || variable.name.size() > 4096 || has_nul(variable.name) ||
            variable.name.find(equal) != ProcessString::npos)
            return error(ProcessStatus::InvalidInput, "Invalid process environment variable");
        if (!charge(total, variable.name.size() + 2) || (variable.value && !charge(total, variable.value->size())))
            return error(ProcessStatus::InvalidInput, "Process environment character budget exceeded");
        if (variable.value && has_nul(*variable.value))
            return error(ProcessStatus::InvalidInput, "Invalid process environment variable");
        if (!proposed.emplace(variable.name).second)
            return error(ProcessStatus::InvalidInput, "Duplicate process environment variable");
    }
    if (input.snapshot) {
        for (const auto& entry : input.snapshot->entries()) {
            if (auto stopped = cancelled(stop))
                return stopped;
            const auto split = entry.find(equal, entry.starts_with(equal) ? 1 : 0);
            values.emplace(entry.substr(0, split), entry.substr(split + 1));
        }
    } else if (input.inherit) {
        if (auto failed = inherited(values, stop))
            return failed;
    }
    for (const auto& variable : input.variables) {
        if (auto stopped = cancelled(stop))
            return stopped;
        values.erase(variable.name);
        if (variable.value)
            values.emplace(variable.name, *variable.value);
    }
    if (values.size() > process_environment_variables)
        return error(ProcessStatus::InvalidInput, "Merged process environment variable budget exceeded");
    total = 1;
    for (const auto& [name, value] : values)
        if (!charge(total, name.size() + 2) || !charge(total, value.size()))
            return error(ProcessStatus::InvalidInput, "Merged process environment character budget exceeded");
    return {};
}
#ifdef _WIN32
constexpr std::string_view snapshot_tag = "diffzilla/environment/windows/v1";
#else
constexpr std::string_view snapshot_tag = "diffzilla/environment/posix/v1";
#endif
void integer(std::string& out, std::uint64_t value)
{
    for (unsigned n = 0; n < 8; ++n)
        out.push_back(static_cast<char>((value >> (n * 8)) & 255));
}
std::shared_ptr<const CapturedProcessEnvironment> seal(const Values& values)
{
    std::vector<ProcessString> entries;
    entries.reserve(values.size());
    std::string encoded(snapshot_tag);
    integer(encoded, values.size());
    for (const auto& [name, value] : values) {
        ProcessString entry = name;
        entry += equal;
        entry += value;
        integer(encoded, entry.size());
        using U = std::make_unsigned_t<ProcessString::value_type>;
        for (const auto unit : entry)
            for (unsigned n = 0; n < sizeof(U); ++n)
                encoded.push_back(static_cast<char>((static_cast<U>(unit) >> (n * 8)) & 255));
        entries.push_back(std::move(entry));
    }
    return ProcessEnvironmentAccess::make(std::move(entries), std::move(encoded));
}
} // namespace
std::optional<ProcessResult> freeze_process_environment(const ProcessEnvironment& input, ProcessEnvironment& output,
                                                        std::stop_token stop)
{
    try {
        Values values;
        if (auto failed = resolve(input, values, stop))
            return failed;
        ProcessEnvironment staged;
        staged.inherit = false;
        staged.snapshot = seal(values);
        if (auto stopped = cancelled(stop))
            return stopped;
        output = std::move(staged);
        return {};
    } catch (const EnvironmentFailure&) {
        return error(ProcessStatus::Failed, "Cannot compare process environment variable names");
    }
}
std::optional<ProcessResult>
read_process_environment_snapshot(std::string_view encoded, std::shared_ptr<const CapturedProcessEnvironment>& output,
                                  std::stop_token stop)
{
    if (auto stopped = cancelled(stop))
        return stopped;
    const auto malformed = [] { return error(ProcessStatus::InvalidInput, "The recorded process environment is invalid"); };
    if (encoded.size() > process_environment_snapshot_bytes || !encoded.starts_with(snapshot_tag))
        return malformed();
    std::size_t at = snapshot_tag.size();
    const auto number = [&](std::uint64_t& value) {
        if (encoded.size() - at < 8)
            return false;
        value = 0;
        for (unsigned n = 0; n < 8; ++n)
            value |= std::uint64_t(static_cast<unsigned char>(encoded[at++])) << (n * 8);
        return true;
    };
    std::uint64_t count;
    if (!number(count) || count > process_environment_variables)
        return malformed();
    try {
        Values values;
        std::size_t total = 1;
        for (std::uint64_t n = 0; n < count; ++n) {
            if (auto stopped = cancelled(stop))
                return stopped;
            std::uint64_t size;
            if (!number(size) || size > (encoded.size() - at) / sizeof(ProcessString::value_type) ||
                size >= process_environment_characters || !charge(total, static_cast<std::size_t>(size) + 1))
                return malformed();
            ProcessString entry;
            entry.reserve(static_cast<std::size_t>(size));
            for (std::uint64_t i = 0; i < size; ++i) {
                if ((i & 4095) == 0)
                    if (auto stopped = cancelled(stop))
                        return stopped;
                using U = std::make_unsigned_t<ProcessString::value_type>;
                U unit = 0;
                for (unsigned b = 0; b < sizeof(U); ++b)
                    unit = static_cast<U>(unit | (std::uint64_t(static_cast<unsigned char>(encoded[at++])) << (b * 8)));
                entry.push_back(static_cast<ProcessString::value_type>(unit));
            }
            const auto split = entry.find(equal,
#ifdef _WIN32
                                          entry.starts_with(equal) ? 1 : 0
#else
                                          0
#endif
            );
            if (has_nul(entry) || split == View::npos || !split ||
                !values.emplace(entry.substr(0, split), entry.substr(split + 1)).second)
                return malformed();
        }
        if (at != encoded.size())
            return malformed();
        auto staged = seal(values);
        if (staged->encoded() != encoded)
            return malformed();
        if (auto stopped = cancelled(stop))
            return stopped;
        output = std::move(staged);
        return {};
    } catch (const EnvironmentFailure&) {
        return error(ProcessStatus::Failed, "Cannot compare process environment variable names");
    }
}
std::optional<ProcessResult> prepare_process_environment(const ProcessEnvironment& input,
                                                         PreparedProcessEnvironment& output, std::stop_token stop)
{
    if (auto stopped = cancelled(stop))
        return stopped;
    if (input.inherit && input.variables.empty() && !input.snapshot) {
        output = PreparedProcessEnvironment{};
        return {};
    }
    try {
        Values values;
        if (auto failed = resolve(input, values, stop))
            return failed;
        PreparedProcessEnvironment staged;
        staged.custom = true;
#ifdef _WIN32
        std::size_t total = 1;
        for (const auto& [name, value] : values)
            total += name.size() + value.size() + 2;
        staged.block.reserve(std::max<std::size_t>(2, total));
        for (const auto& [name, value] : values) {
            staged.block.insert(staged.block.end(), name.begin(), name.end());
            staged.block.push_back(equal);
            staged.block.insert(staged.block.end(), value.begin(), value.end());
            staged.block.push_back(0);
        }
        staged.block.push_back(0);
        if (staged.block.size() == 1)
            staged.block.push_back(0);
#else
        staged.entries.reserve(values.size());
        for (const auto& [name, value] : values) {
            ProcessString entry = name;
            entry += equal;
            entry += value;
            staged.entries.push_back(std::move(entry));
        }
#endif
        if (auto stopped = cancelled(stop))
            return stopped;
        output = std::move(staged);
        return {};
    } catch (const EnvironmentFailure&) {
        return error(ProcessStatus::Failed, "Cannot compare process environment variable names");
    }
}
} // namespace diffzilla::detail
