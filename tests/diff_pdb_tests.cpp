#include "diffzilla/diff_pdb.hpp"
#include <algorithm>
#include <chrono>
#include <fstream>
#include <iostream>
#include <random>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
#include "allocation_counter.hpp"
#endif

using namespace diffzilla;
namespace diff = diffzilla::diff;
namespace
{
using Bytes = std::vector<std::byte>;
void require(bool yes, const char* message)
{
    if (!yes)
        throw std::runtime_error(message);
}
void put(Bytes& b, std::size_t at, std::uint32_t value, unsigned width = 4)
{
    for (unsigned n = 0; n < width; ++n)
        b.at(at + n) = std::byte((value >> (8 * n)) & 255);
}
// Authored small MSF: discontiguous directory/TPI pages; old stream zero
// deliberately aliases current TPI pages. Serialized pointer values are junk.
Bytes fixture(unsigned page_size = 1024)
{
    const unsigned first = page_size == 1024 ? 17 : page_size == 2048 ? 9 : 3;
    const unsigned pages = first + 9;
    Bytes out(pages * page_size);
    constexpr std::string_view magic{"Microsoft C/C++ program database 2.00\r\n\x1aJG\0\0", 44};
    std::transform(magic.begin(), magic.end(), out.begin(), [](char c) { return std::byte(c); });
    put(out, 44, page_size);
    put(out, 48, 1, 2);
    put(out, 50, pages, 2);
    put(out, 56, 0xfefefefe);
    Bytes info(12);
    put(info, 0, 19960307);
    put(info, 4, 0x12345678);
    put(info, 8, 0);
    Bytes tpi(56 + 1120);
    put(tpi, 0, 19961031);
    put(tpi, 4, 56);
    put(tpi, 8, 0x1000);
    put(tpi, 12, 0x1000 + 280);
    put(tpi, 16, 1120);
    for (std::size_t at = 56; at < tpi.size(); at += 4) {
        put(tpi, at, 2, 2);
        put(tpi, at + 2, 0x1001, 2);
    }
    const unsigned ntypes = (unsigned(tpi.size()) + page_size - 1) / page_size;
    Bytes directory(4 + 140 * 8 + 2 * (2 + ntypes));
    put(directory, 0, 140, 2);
    for (unsigned n = 0; n < 140; ++n) {
        put(directory, 4 + 8 * n, 0xffffffff);
        put(directory, 8 + 8 * n, 0xbad0bad0);
    }
    put(directory, 4, page_size);
    put(directory, 12, unsigned(info.size()));
    put(directory, 20, unsigned(tpi.size()));
    std::size_t cursor = 4 + 140 * 8;
    put(directory, cursor, first + 1, 2);
    cursor += 2; // historical stream zero alias
    put(directory, cursor, first + 3, 2);
    cursor += 2;
    for (unsigned n = 0; n < ntypes; ++n) {
        put(directory, cursor, first + 1 + 4 * n, 2);
        cursor += 2;
    }
    put(out, 52, unsigned(directory.size()));
    const auto scatter = [&](const Bytes& from, unsigned page, unsigned stride) {
        for (std::size_t at = 0, n = 0; at < from.size(); ++n) {
            const auto size = std::min<std::size_t>(page_size, from.size() - at);
            std::copy_n(from.begin() + at, size, out.begin() + (page + stride * n) * page_size);
            at += size;
        }
    };
    scatter(info, first + 3, 1);
    scatter(tpi, first + 1, 4);
    scatter(directory, first + 2, 4);
    for (std::size_t n = 0; n < (directory.size() + page_size - 1) / page_size; ++n)
        put(out, 60 + 2 * n, first + 2 + 4 * unsigned(n), 2);
    return out;
}
template <class F> void refused(F action)
{
    try {
        action();
    } catch (const ValidationError&) {
        return;
    }
    throw std::runtime_error("Malformed or over-budget PDB accepted");
}
void valid()
{
    for (const auto page : {1024u, 2048u, 4096u}) {
        auto bytes = fixture(page);
        const auto pdb = diff::parse_pdb_types(bytes);
        require(pdb.signature() == 0x12345678 && pdb.age() == 0, "Signature/VC5 age-zero identity");
        require(pdb.first_type() == 0x1000 && pdb.end_type() == 0x1118 && pdb.records().size() == 1120,
                "TPI index range");
        const auto hash = pdb.sha256();
        require(hash.size() == 64 && pdb.retained_bytes() > bytes.size(), "Hash or charge missing");
        auto copy = pdb;
        auto rvalue = std::move(copy);
        bytes.clear();
        require(copy.sha256() == hash && rvalue.records().size() == 1120, "Shared immutable capture lost its data");
    }
    auto bytes = fixture();
    NativeTaskControl progress;
    progress.progress = [&](const auto&) {
        bytes.clear();
        bytes.shrink_to_fit();
    };
    auto captured = diff::parse_pdb_types(bytes, {}, &progress);
    require(captured.sha256() == diff::parse_pdb_types(fixture()).sha256(), "Callback changed captured bytes");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl cancelled{stop.get_token()};
    try {
        (void)diff::parse_pdb_types(fixture(), {}, &cancelled);
        require(false, "Cancelled parse returned");
    } catch (const TaskCancelled&) {
    }
    std::stop_source later;
    NativeTaskControl mid{later.get_token()};
    mid.progress = [&](const auto&) { later.request_stop(); };
    try {
        (void)diff::parse_pdb_types(fixture(), {}, &mid);
        require(false, "Mid-cancel returned");
    } catch (const TaskCancelled&) {
    }
}
#if defined(DIFFZILLA_ENABLE_ALLOCATION_FAILURES) && !defined(_DEBUG)
void allocation_failures()
{
    using namespace diffzilla::benchmark;
    const auto bytes = fixture();
    const auto expected = diff::parse_pdb_types(bytes).sha256();
    begin_allocations();
    const auto complete = diff::parse_pdb_types(bytes);
    const auto count = end_allocations().calls;
    require(count > 0, "PDB fault fixture did not allocate");
    for (std::uint64_t n = 0; n < count; ++n) {
        fail_allocation_after(n);
        bool refused = false;
        try {
            (void)diff::parse_pdb_types(bytes);
        } catch (const std::bad_alloc&) {
            refused = true;
        }
        const auto triggered = end_allocation_failure();
        require(triggered && refused, "PDB allocation refusal was hidden");
        require(complete.sha256() == expected, "Failed capture changed retained evidence");
    }
    require(diff::parse_pdb_types(bytes).sha256() == expected, "PDB capture failed after allocation sweep");
    std::cout << "PDB allocation positions: " << count << '\n';
}
#endif
void file_capture()
{
    namespace fs = std::filesystem;
    struct Scratch {
        fs::path root, file;
        bool owned = false;
        ~Scratch()
        {
            if (!owned)
                return;
            std::error_code e;
            fs::remove(file, e);
            fs::remove(root, e);
        }
    } scratch;
    scratch.root =
        fs::temp_directory_path() /
        fs::path("diffzilla-pdb-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    require(fs::create_directory(scratch.root), "PDB scratch directory not fresh");
    scratch.owned = true;
    scratch.file = scratch.root / fs::path(u8"selected type map-\u03bb.pdb");
    const auto bytes = fixture();
    {
        std::ofstream out(scratch.file, std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
    const auto expected = diff::parse_pdb_types(bytes).sha256();
    const auto loaded = diff::load_pdb_types(scratch.file);
    require(loaded.sha256() == expected && loaded.records().size() == 1120, "Selected PDB capture changed bytes");
    auto public_path = scratch.file;
    NativeTaskControl path_change;
    path_change.progress = [&](const auto& p) {
        if (p.phase == "pdb-read")
            public_path.clear();
    };
    require(diff::load_pdb_types(public_path, {}, &path_change).sha256() == expected && public_path.empty(),
            "Callback mutation changed the selected PDB path snapshot");
    NativeTaskControl observer;
    observer.progress = [](const auto& p) {
        if (p.phase == "pdb-read")
            throw std::runtime_error("PDB observer refusal");
    };
    try {
        (void)diff::load_pdb_types(scratch.file, {}, &observer);
        require(false, "Observer failure was hidden");
    } catch (const std::runtime_error& e) {
        require(std::string_view(e.what()) == "PDB observer refusal", "Wrong observer failure");
    }
#if defined(DIFFZILLA_ENABLE_ALLOCATION_FAILURES) && !defined(_DEBUG)
    {
        using namespace diffzilla::benchmark;
        begin_allocations();
        (void)diff::load_pdb_types(scratch.file);
        const auto count = end_allocations().calls;
        require(count > 0, "PDB file capture did not allocate");
        for (std::uint64_t n = 0; n < count; ++n) {
            fail_allocation_after(n);
            bool failed = false;
            try {
                (void)diff::load_pdb_types(scratch.file);
            } catch (const std::bad_alloc&) {
                failed = true;
            } catch (const ValidationError&) {
                failed = true;
            }
            const auto triggered = end_allocation_failure();
            require(triggered && failed, "PDB file capture hid an allocation refusal");
            require(loaded.sha256() == expected, "Capture refusal changed retained PDB bytes");
#ifdef _WIN32
            const auto writable = CreateFileW(scratch.file.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                              nullptr, OPEN_EXISTING, 0, nullptr);
            require(writable != INVALID_HANDLE_VALUE, "Allocation failure leaked a PDB read handle");
            CloseHandle(writable);
#endif
        }
        std::cout << "PDB file capture allocation positions: " << count << '\n';
    }
#endif
    refused([&] { (void)diff::load_pdb_types({}); });
    refused([&] { (void)diff::load_pdb_types(scratch.root); });
    refused([&] { (void)diff::load_pdb_types(scratch.root / "absent.pdb"); });
    auto limits = diff::PdbTypeLimits{};
    limits.input_bytes = bytes.size() - 1;
    refused([&] { (void)diff::load_pdb_types(scratch.file, limits); });
    limits = {};
    limits.retained_bytes = bytes.size() * 2 - 1;
    refused([&] { (void)diff::load_pdb_types(scratch.file, limits); });
    std::stop_source stop;
    NativeTaskControl cancel{stop.get_token()};
    cancel.progress = [&](const auto& p) {
        if (p.phase == "pdb-read")
            stop.request_stop();
    };
    try {
        (void)diff::load_pdb_types(scratch.file, {}, &cancel);
        require(false, "PDB read cancellation ignored");
    } catch (const TaskCancelled&) {
    }
#ifdef _WIN32
    HANDLE writer = CreateFileW(scratch.file.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                OPEN_EXISTING, 0, nullptr);
    require(writer != INVALID_HANDLE_VALUE, "PDB fixture writer open failed");
    try {
        refused([&] { (void)diff::load_pdb_types(scratch.file); });
    } catch (...) {
        CloseHandle(writer);
        throw;
    }
    CloseHandle(writer);
    bool checked = false;
    NativeTaskControl progress;
    progress.progress = [&](const auto& p) {
        if (p.phase != "pdb-read")
            return;
        checked = true;
        const auto write = CreateFileW(scratch.file.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                       OPEN_EXISTING, 0, nullptr);
        const auto erase =
            CreateFileW(scratch.file.c_str(), DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                        OPEN_EXISTING, 0, nullptr);
        const auto blocked = write == INVALID_HANDLE_VALUE && erase == INVALID_HANDLE_VALUE;
        if (write != INVALID_HANDLE_VALUE)
            CloseHandle(write);
        if (erase != INVALID_HANDLE_VALUE)
            CloseHandle(erase);
        require(blocked, "Capture admitted a writer or delete handle");
    };
    require(diff::load_pdb_types(scratch.file, {}, &progress).sha256() == expected && checked,
            "Read lease callback did not run");
#else
    bool changed = false;
    NativeTaskControl progress;
    progress.progress = [&](const auto& p) {
        if (p.phase == "pdb-read" && !changed) {
            changed = true;
            std::ofstream out(scratch.file, std::ios::binary | std::ios::app);
            out.put('x');
        }
    };
    refused([&] { (void)diff::load_pdb_types(scratch.file, {}, &progress); });
#endif
}
void invalid()
{
    const auto change = [](std::size_t at, std::uint32_t value, unsigned width = 4) {
        auto b = fixture();
        put(b, at, value, width);
        refused([&] { (void)diff::parse_pdb_types(b); });
    };
    change(0, 0);
    change(44, 512);
    change(48, 3, 2);
    change(50, 65535, 2);
    change(52, 0);
    change(52, 1000000);
    change(60, 1, 2);
    change(60, 26, 2);
    change(62, 19, 2); // reserved/outside/duplicate dir page
    const std::size_t dir = 19 * 1024, table = dir + 4;
    change(dir, 4097, 2);
    change(table + 8, 0xffffffff);
    change(table + 16, 0xffffffff);
    change(23 * 1024 + 102, 19, 2); // info aliases current directory
    change(23 * 1024 + 104, 20, 2); // TPI aliases info
    change(23 * 1024 + 106, 18, 2); // duplicate TPI page
    change(20 * 1024, 19990903);    // unsupported info
    change(18 * 1024, 20040203);
    change(18 * 1024 + 4, 20);
    change(18 * 1024 + 8, 0xfff);
    change(18 * 1024 + 12, 0x1001);
    change(18 * 1024 + 16, 1121);
    change(18 * 1024 + 56, 1, 2);
    change(18 * 1024 + 56, 65535, 2);
    auto bytes = fixture();
    diff::PdbTypeLimits limits;
    limits.input_bytes = bytes.size() - 1;
    refused([&] { (void)diff::parse_pdb_types(bytes, limits); });
    limits = {};
    limits.retained_bytes = bytes.size();
    refused([&] { (void)diff::parse_pdb_types(bytes, limits); });
    limits = {};
    limits.streams = 139;
    refused([&] { (void)diff::parse_pdb_types(bytes, limits); });
    limits = {};
    limits.types = 279;
    refused([&] { (void)diff::parse_pdb_types(bytes, limits); });
    for (std::size_t n = 0; n < bytes.size(); n += 97)
        refused([&] { (void)diff::parse_pdb_types(std::span{bytes}.first(n)); });
    std::mt19937 rng(0x50444232);
    for (unsigned n = 0; n < 300; ++n) {
        auto corrupt = bytes;
        for (unsigned k = 0; k < 4; ++k)
            corrupt[rng() % corrupt.size()] = std::byte(rng() & 255);
        try {
            (void)diff::parse_pdb_types(corrupt);
        } catch (const ValidationError&) {
        }
    }
}
} // namespace
int main()
{
    try {
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
#ifdef _DEBUG
        return 77; // Checked-iterator allocation is not a recoverable injection boundary.
#else
        allocation_failures();
        file_capture();
#endif
#else
        valid();
        invalid();
        file_capture();
#endif
        std::cout << "PDB type-server container tests passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
