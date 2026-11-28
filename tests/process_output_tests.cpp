#include "../src/process_output.hpp"
#include <iostream>
#include <random>
#include <stdexcept>
#include "test_case.hpp"
namespace
{
using namespace diffzilla::detail;
using ::diffzilla::test::need;
void tests()
{
    std::mt19937 random(0x5eeda11);
    for (unsigned trial = 0; trial < 1200; ++trial) {
        const std::size_t limit = trial % 129;
        for (const auto policy : {ProcessOutputPolicy::RetainTail, ProcessOutputPolicy::HardLimit}) {
            CapturedOutput capture(limit, policy);
            std::string emitted;
            for (unsigned chunk = 0; chunk < 100; ++chunk) {
                std::string bytes(random() % 163, 0);
                for (auto& byte : bytes)
                    byte = static_cast<char>(random() & 255);
                emitted += bytes;
                const bool kept = capture.append(bytes.data(), bytes.size());
                const auto count = std::min(limit, emitted.size());
                const auto expected = policy == ProcessOutputPolicy::RetainTail ? emitted.substr(emitted.size() - count)
                                                                                : emitted.substr(0, count);
                auto snapshot = capture;
                need(snapshot.take() == expected && capture.discarded() == emitted.size() - count,
                     "Capture order or omitted-byte count disagrees with independent byte oracle");
                need(kept == (policy == ProcessOutputPolicy::RetainTail || emitted.size() <= limit),
                     "Capture overflow policy changed");
                if (!kept)
                    break;
            }
        }
    }
    // Force wraps on both sides of the storage boundary with tiny writes.
    CapturedOutput wrapped(7, ProcessOutputPolicy::RetainTail);
    for (const std::string bytes : {"abc", "de", "fg", "hi", "jkl", "mn", "o"})
        need(wrapped.append(bytes.data(), bytes.size()), "Tail refused");
    need(wrapped.take() == "ijklmno" && wrapped.discarded() == 8, "Small writes did not wrap in chronological order");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"tests", tests},
    });
}
