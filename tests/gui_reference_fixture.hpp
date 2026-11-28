#pragma once

#include "gui/session.hpp"
#include "diffzilla/relocation_conversion.hpp"

#include <QSemaphore>
#include <QTemporaryDir>

#include <algorithm>
#include <atomic>
#include <fstream>
#include <memory>
#include <stdexcept>

namespace reference_test {
using namespace diffzilla;
using namespace diffzilla::gui;
inline constexpr unsigned pointer_count = 2300;
inline constexpr std::size_t incoming_count = pointer_count + 5;

inline void require(bool value, std::string_view message)
{
    if (!value) throw std::runtime_error(std::string(message));
}

inline std::string pointer_id(unsigned index)
{
    auto digits = std::to_string(index);
    return "pointer-" + std::string(4 - digits.size(), '0') + digits;
}

struct Fixture {
    QTemporaryDir directory;
    QString project_path, image_path;
    Project project;

    explicit Fixture(bool crowded = false)
    {
        require(directory.isValid(), "Cannot create reference fixture directory");
        project_path = directory.filePath("project"); image_path = directory.filePath("reference-input.exe");
        std::vector<std::byte> bytes(0x2c00);
        const auto put16 = [&](std::size_t offset, std::uint16_t value) {
            for (unsigned i = 0; i < 2; ++i) bytes.at(offset + i) = static_cast<std::byte>(value >> (8 * i));
        };
        const auto put32 = [&](std::size_t offset, std::uint32_t value) {
            for (unsigned i = 0; i < 4; ++i) bytes.at(offset + i) = static_cast<std::byte>(value >> (8 * i));
        };
        constexpr std::size_t pe = 0x80, optional = pe + 24, table = optional + 224;
        put16(0, 0x5a4d); put32(0x3c, pe); put32(pe, 0x4550);
        put16(pe + 4, 0x14c); put16(pe + 6, 3); put16(pe + 20, 224); put16(pe + 22, 0x102);
        put16(optional, 0x10b); put32(optional + 28, 0x400000);
        put32(optional + 32, 0x1000); put32(optional + 36, 0x200);
        put32(optional + 56, 0x6000); put32(optional + 60, 0x200); put32(optional + 92, 16);
        const auto section = [&](unsigned index, std::string_view name, std::uint32_t rva,
                                 std::uint32_t raw, std::uint32_t size, std::uint32_t flags) {
            const auto offset = table + index * 40;
            for (std::size_t i = 0; i < name.size(); ++i) bytes.at(offset + i) = static_cast<std::byte>(name[i]);
            put32(offset + 8, size); put32(offset + 12, rva); put32(offset + 16, size);
            put32(offset + 20, raw); put32(offset + 36, flags);
        };
        section(0, ".text", 0x1000, 0x200, 0x200, 0x60000020);
        section(1, ".data", 0x2000, 0x400, 0x200, 0xc0000040);
        section(2, ".rdata", 0x3000, 0x600, 0x2600, 0x40000040);
        std::fill(bytes.begin() + 0x200, bytes.begin() + 0x400, std::byte{0x90});
        bytes[0x200] = std::byte{0xc7}; bytes[0x201] = std::byte{0x05};
        put32(0x202, 0x402000); put32(0x206, 0x402040);
        bytes[0x210] = std::byte{0xe8}; put32(0x211, 0x2040 - 0x1015);
        put32(0x218, 0x402040); put32(0x21c, 0x402040); put32(0x224, 0x402010);
        bytes[0x300] = std::byte{0xe8}; put32(0x301, 0x2040 - 0x1105);
        bytes[0x307] = std::byte{0xb8}; put32(0x308, 0x402040);
        if (crowded) put32(0x4e0, 0x402080);
        for (unsigned i = 0; i < pointer_count; ++i) put32(0x600 + i * 4, 0x402040);
        auto& p = project;
        p.id = "reference-project"; p.name = "Synthetic reference browser";
        p.image = {"image", "reference-input.exe", sha256(bytes), 0x400000, 0x6000};
        p.sections = {{"text", ".text", Rva{0x1000}, 0x1200}, {"data", ".data", Rva{0x2000}, 0x2200},
                      {"rdata", ".rdata", Rva{0x3000}, 0x5600}};
        p.modules = {{"main", "Main", "main.obj", "modules/main.toml"},
                     {"other", "Other", "other.obj", "modules/other.toml"}};
        p.contributions = {{"c-code", "main", "text", Rva{0x1000}, 0x30, SectionKind::Code, 1},
                           {"c-other", "other", "text", Rva{0x1100}, 0x10, SectionKind::Code, 1},
                           {"c-array", "main", "data", Rva{0x2000}, 0x40, SectionKind::Data, 4},
                           {"c-next", "main", "data", Rva{0x2040}, 0x10, SectionKind::Data, 4},
                           {"c-overlap-a", "main", "data", Rva{0x2080}, 0x40, SectionKind::Data, 4},
                           {"c-overlap-b", "other", "data", Rva{0x2090}, 0x20, SectionKind::Data, 4},
                           {"c-table", "main", "rdata", Rva{0x3000}, pointer_count * 4, SectionKind::ReadOnlyData, 4}};
        p.symbols = {{"s-entry", "Entry", {}, "c-code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function},
                     {"s-other", "OtherEntry", {}, "c-other", Rva{0x1100}, SymbolBinding::External, SymbolKind::Function},
                     {"s-array", "Array", {}, "c-array", Rva{0x2000}},
                     {"s-next", "Next", {}, "c-next", Rva{0x2040}},
                     {"s-next-alias", "NextAlias", {}, "c-next", Rva{0x2040}},
                     {"s-overlap-a", "FirstClaim", {}, "c-overlap-a", Rva{0x2080}},
                     {"s-overlap-b", "SecondClaim", {}, "c-overlap-b", Rva{0x2090}},
                     {"s-table", "PointerTable", {}, "c-table", Rva{0x3000}}};
        p.references = {{"r-first", "c-code", Rva{0x1002}, RelocationKind::Dir32, "s-array", 0, Rva{0x2000}},
                        {"r-second", "c-code", Rva{0x1006}, RelocationKind::Dir32, "s-next", 0, Rva{0x2040}},
                        {"r-call", "c-code", Rva{0x1011}, RelocationKind::Rel32, "s-next", 0, Rva{0x2040}},
                        {"r-rejected", "c-code", Rva{0x1018}, RelocationKind::Dir32, "s-next", 0, Rva{0x2040}, ReferenceState::Rejected},
                        {"r-unresolved", "c-code", Rva{0x101c}, RelocationKind::Dir32, {}, 0, Rva{0x2040}, ReferenceState::Unresolved},
                        {"r-anchor", "c-code", Rva{0x1024}, RelocationKind::Dir32, "anchor:c-array", 0x10, Rva{0x2010}},
                        {"r-other", "c-other", Rva{0x1101}, RelocationKind::Rel32, "s-next", 0, Rva{0x2040}},
                        {"r-alias", "c-other", Rva{0x1108}, RelocationKind::Dir32, "s-next-alias", 0, Rva{0x2040}}};
        for (unsigned i = 0; i < pointer_count; ++i)
            p.references.push_back({pointer_id(i), "c-table", Rva{0x3000 + i * 4}, RelocationKind::Dir32, "s-next", 0, Rva{0x2040}});
        if (crowded) {
            p.contributions.push_back({"c-crowded", "main", "data", Rva{0x20e0}, 8, SectionKind::Data, 4});
            p.symbols.push_back({"s-crowded", "CrowdedFields", {}, "c-crowded", Rva{0x20e0}});
            for (unsigned i = 0; i < 24; ++i)
                p.references.push_back({"crowded-" + std::string(i < 10 ? "0" : "") + std::to_string(i), "c-crowded",
                    Rva{0x20e0}, RelocationKind::Dir32, "s-overlap-a", 0, Rva{0x2080}});
        }
        save_project_new(p, native_path(project_path));
        std::ofstream output(native_path(image_path), std::ios::binary);
        output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        output.close(); require(static_cast<bool>(output), "Cannot write generated reference image");
    }

    QString editable_copy(const QString& name) const
    {
        const auto path = directory.filePath(name);
        auto converted = project; convert_undecided_relocations(converted);
        save_project_new(converted, native_path(path));
        return path;
    }
};

class WorkerGate {
public:
    explicit WorkerGate(Session& session) : state_(std::make_shared<State>())
    {
        session.enqueue([state = state_] { state->entered = true; state->release.acquire(); });
    }
    ~WorkerGate() { release(); }
    bool entered() const { return state_->entered.load(); }
    void release() { if (!released_) { released_ = true; state_->release.release(); } }
private:
    struct State { std::atomic_bool entered{false}; QSemaphore release; };
    std::shared_ptr<State> state_;
    bool released_ = false;
};
} // namespace reference_test
