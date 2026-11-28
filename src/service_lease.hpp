#pragma once

#include <filesystem>
#include <memory>
#include <string>
#include <string_view>

namespace diffzilla::detail {

void service_no_link(const std::filesystem::path& path);
std::string service_read_file(const std::filesystem::path& path, std::size_t limit);
void service_write_file(const std::filesystem::path& path, std::string_view bytes);
void service_write_new_file(const std::filesystem::path& path, std::string_view bytes);

class ServiceLease {
public:
    explicit ServiceLease(const std::filesystem::path& project);
    ~ServiceLease();
    ServiceLease(const ServiceLease&) = delete;
    ServiceLease& operator=(const ServiceLease&) = delete;
    const std::filesystem::path& directory() const noexcept;
private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace diffzilla::detail
