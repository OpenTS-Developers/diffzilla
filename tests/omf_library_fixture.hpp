#pragma once
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// Writes OMF modules and libraries record by record, so that no test needs a real one.
namespace diffzilla::testing {
struct OmfModule {
    std::vector<std::byte> bytes;

    explicit OmfModule(std::string_view name) { record(0x80, text(name)); }
    static std::string text(std::string_view value) { return std::string(1, static_cast<char>(value.size())) + std::string(value); }
    static std::string number(std::uint32_t value, unsigned width)
    {
        std::string out;
        for (unsigned n = 0; n < width; ++n) out += static_cast<char>(value >> (n * 8));
        return out;
    }
    OmfModule& record(std::uint8_t type, std::string_view body)
    {
        const auto whole = std::string(1, static_cast<char>(type)) + number(static_cast<std::uint32_t>(body.size() + 1), 2) + std::string(body);
        unsigned sum = 0;
        for (const unsigned char c : whole) {
            sum += c;
            bytes.push_back(std::byte{c});
        }
        bytes.push_back(static_cast<std::byte>(0u - sum));
        return *this;
    }
    // One 32-bit code segment with a function at its start for each name, all of them at offset 0 but the first.
    OmfModule& code(std::string_view contents, std::initializer_list<std::string_view> publics, const char* segment = "_TEXT", const char* kind = "CODE")
    {
        record(0x96, text("") + text(segment) + text(kind));
        record(0x99, "\xa9" + number(static_cast<std::uint32_t>(contents.size()), 4) + "\x02\x03\x01");
        for (const auto name : publics) record(0x91, std::string("\0\1", 2) + text(name) + number(0, 4) + std::string(1, '\0'));
        return record(0xa1, "\x01" + number(0, 4) + std::string(contents));
    }
    OmfModule& data(std::string_view contents, std::initializer_list<std::string_view> publics) { return code(contents, publics, "_DATA", "DATA"); }
    // The same for data that is one address.
    OmfModule& pointer(std::initializer_list<std::string_view> publics)
    {
        code(std::string(4, '\0'), publics);
        return record(0x9d, std::string("\xe4\0\x54\1", 4)); // 32-bit, to the start of the segment itself.
    }
    // The same for data without bytes.
    OmfModule& uninitialized(std::uint32_t size, std::initializer_list<std::string_view> publics)
    {
        record(0x96, text("") + text("_BSS") + text("BSS"));
        record(0x99, "\xa9" + number(size, 4) + "\x02\x03\x01");
        for (const auto name : publics) record(0x91, std::string("\0\1", 2) + text(name) + number(0, 4) + std::string(1, '\0'));
        return *this;
    }
    OmfModule& import(std::string_view symbol, std::string_view dll, std::string_view name)
    {
        return record(0x88, std::string("\x80\xa0\x01\0", 4) + text(symbol) + text(dll) + text(name));
    }
    OmfModule& import(std::string_view symbol, std::string_view dll, std::uint16_t ordinal)
    {
        return record(0x88, "\x80\xa0\x01\x01" + text(symbol) + text(dll) + number(ordinal, 2));
    }
    OmfModule& end() { return record(0x8a, std::string(1, '\0')); }
};

struct OmfLibrary {
    std::size_t page;
    std::vector<std::byte> bytes;
    std::vector<std::size_t> starts;

    explicit OmfLibrary(std::size_t page = 16) : page(page), bytes(page)
    {
        bytes[0] = std::byte{0xf0};
        put(1, page - 3, 2);
    }
    void put(std::size_t at, std::size_t value, unsigned width)
    {
        for (unsigned n = 0; n < width; ++n) bytes.at(at + n) = static_cast<std::byte>(value >> (n * 8));
    }
    OmfLibrary& add(const OmfModule& module)
    {
        starts.push_back(bytes.size());
        bytes.insert(bytes.end(), module.bytes.begin(), module.bytes.end());
        bytes.resize((bytes.size() + page - 1) / page * page);
        return *this;
    }
    // The end record and a dictionary of one block with nothing in it.
    OmfLibrary& finish()
    {
        const auto end = bytes.size();
        bytes.resize((end + 4 + 511) / 512 * 512);
        put(end, 0xf1, 1);
        put(end + 1, bytes.size() - end - 3, 2);
        put(3, bytes.size(), 4);
        put(7, 1, 2);
        bytes.resize(bytes.size() + 512);
        return *this;
    }
};
} // namespace diffzilla::testing
