#pragma once

#include "diffzilla/service_jobs.hpp"

#include <iosfwd>

namespace diffzilla::rpc {

struct ServiceRpcOptions {
    std::size_t workers = 4;
    std::size_t response_bytes = 4 * 1024 * 1024;
    ServiceJobLimits job_limits;
};

// Drains queued requests at EOF; returns nonzero if a transport stream fails.
int run_stdio_service(MappingService& service, std::istream& input, std::ostream& output,
                      ServiceRpcOptions options = {});

} // namespace diffzilla::rpc
