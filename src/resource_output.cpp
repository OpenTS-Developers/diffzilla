#include "diffzilla/resource_output.hpp"
#include <algorithm>
namespace diffzilla
{
namespace
{
void need(bool value, const char* message)
{
    if (!value)
        throw ValidationError(std::string("Win32 RES output: ") + message);
}
struct Meter {
    const ResourceOutputLimits& limits;
    const NativeTaskControl* control;
    std::size_t memory = 4096, work = 0;
    void charge(std::size_t count, std::size_t width = 1)
    {
        if (count && width > (limits.working_bytes - memory) / count)
            throw ExportLimitError("Win32 RES output: working-memory limit exceeded");
        memory += count * width;
    }
    void step(std::size_t n = 1)
    {
        if (n > limits.work - work)
            throw ExportLimitError("Win32 RES output: work limit exceeded");
        work += n;
        detail::task_checkpoint(control);
    }
    std::size_t name_size(const PeResourceName& name)
    {
        if (!name.named) {
            need(name.id <= 65535 && name.text.empty(), "ordinal exceeds 16 bits or contains text");
            step(2);
            return 4;
        }
        need(name.id == 0, "named identifier contains a numeric ID");
        if (name.text.size() > limits.name_units)
            throw ExportLimitError("Win32 RES output: name-unit limit exceeded");
        step(name.text.size() + 1);
        need(name.text.empty() || name.text.front() != 0xffff, "name begins with the ordinal marker");
        need(std::find(name.text.begin(), name.text.end(), char16_t{}) == name.text.end(),
             "name contains an embedded NUL");
        charge(name.text.size() + 1, 2);
        return (name.text.size() + 1) * 2;
    }
};
constexpr std::size_t align4(std::size_t n) { return (n + 3) & ~std::size_t{3}; }
std::size_t bounded_add(std::size_t value, std::size_t extra, std::size_t limit)
{
    if (value > limit || extra > limit - value)
        throw ExportLimitError("Win32 RES output: output-byte limit exceeded");
    return value + extra;
}
struct Writer {
    std::vector<std::byte>& bytes;
    Meter& meter;
    std::size_t at = 32;
    void room(std::size_t n) const { need(at <= bytes.size() && n <= bytes.size() - at, "internal extent mismatch"); }
    void number(std::uint32_t value, unsigned width)
    {
        room(width);
        for (unsigned n = 0; n < width; ++n)
            bytes[at++] = static_cast<std::byte>((value >> (8 * n)) & 255);
    }
    void name(const PeResourceName& value)
    {
        if (!value.named) {
            meter.step(2);
            number(65535, 2);
            number(value.id, 2);
        } else {
            meter.step(value.text.size() + 1);
            for (const auto c : value.text)
                number(c, 2);
            number(0, 2);
        }
    }
    void padding()
    {
        const auto n = align4(at) - at;
        room(n);
        at += n; // The exact output buffer is zero-initialized.
    }
    void block(std::span<const std::byte> input)
    {
        room(input.size());
        for (std::size_t n = 0; n < input.size();) {
            meter.step();
            const auto count = std::min(std::size_t{65536}, input.size() - n);
            std::copy_n(input.begin() + n, count, bytes.begin() + at);
            at += count;
            n += count;
        }
    }
};
} // namespace
void validate_resource_output_limits(const ResourceOutputLimits& limits)
{
    need(limits.output_bytes >= 32 && limits.output_bytes <= 256ull * 1024 * 1024 && limits.working_bytes >= 4096 &&
             limits.working_bytes <= 512ull * 1024 * 1024 && limits.records <= 1000000 && limits.name_units <= 65536 &&
             limits.work && limits.work <= 128000000,
         "invalid limits");
}
std::vector<std::byte> emit_resource_file(std::span<const ResourceOutputRecord> public_records,
                                          const ResourceOutputLimits& public_limits,
                                          const NativeTaskControl* public_control)
{
    detail::task_checkpoint(public_control);
    const auto limits = public_limits;
    validate_resource_output_limits(limits);
    NativeTaskControl observer;
    if (public_control) {
        observer.stop_token = public_control->stop_token;
        observer.progress = public_control->progress;
    }
    const auto* control = &observer;
    if (public_records.size() > limits.records)
        throw ExportLimitError("Win32 RES output: record limit exceeded");
    Meter meter{limits, control};
    meter.charge(public_records.size(), sizeof(ResourceOutputRecord) + 256);
    std::size_t total = 32;
    for (const auto& record : public_records) {
        meter.step();
        auto header = bounded_add(8, meter.name_size(record.type), limits.output_bytes);
        header = bounded_add(header, meter.name_size(record.name), limits.output_bytes);
        header = bounded_add(align4(header), 16, limits.output_bytes);
        need((record.header_extension.size() & 3) == 0, "header extension is not DWORD aligned");
        header = bounded_add(header, record.header_extension.size(), limits.output_bytes);
        total = bounded_add(total, header, limits.output_bytes);
        total = bounded_add(total, record.payload.size(), limits.output_bytes);
        total = bounded_add(total, align4(total) - total, limits.output_bytes);
        meter.charge(record.payload.size());
        meter.charge(record.header_extension.size());
    }
    meter.charge(total);
    std::vector<ResourceOutputRecord> records;
    records.reserve(public_records.size());
    const auto copy = [&](std::span<const std::byte> source, std::vector<std::byte>& destination) {
        destination.resize(source.size());
        for (std::size_t n = 0; n < source.size();) {
            meter.step();
            const auto count = std::min(std::size_t{65536}, source.size() - n);
            std::copy_n(source.begin() + n, count, destination.begin() + n);
            n += count;
        }
    };
    for (const auto& source : public_records) {
        meter.step();
        ResourceOutputRecord record;
        record.type = source.type;
        record.name = source.name;
        record.data_version = source.data_version;
        record.version = source.version;
        record.characteristics = source.characteristics;
        record.memory_flags = source.memory_flags;
        record.language = source.language;
        copy(source.payload, record.payload);
        copy(source.header_extension, record.header_extension);
        records.push_back(std::move(record));
    }
    detail::task_progress(control, "resource-output-owned", 0, records.size());
    std::vector<std::byte> output(total);
    output[4] = std::byte{32};
    output[8] = output[9] = output[12] = output[13] = std::byte{255};
    Writer writer{output, meter};
    meter.step();
    for (std::size_t n = 0; n < records.size(); ++n) {
        meter.step();
        const auto& record = records[n];
        const auto start = writer.at;
        writer.number(static_cast<std::uint32_t>(record.payload.size()), 4);
        writer.number(0, 4); // Filled after all exact header bytes are emitted.
        writer.name(record.type);
        writer.name(record.name);
        writer.padding();
        writer.number(record.data_version, 4);
        writer.number(record.memory_flags, 2);
        writer.number(record.language, 2);
        writer.number(record.version, 4);
        writer.number(record.characteristics, 4);
        writer.block(record.header_extension);
        const auto header_size = static_cast<std::uint32_t>(writer.at - start);
        for (unsigned byte = 0; byte < 4; ++byte)
            output[start + 4 + byte] = static_cast<std::byte>((header_size >> (8 * byte)) & 255);
        writer.block(record.payload);
        writer.padding();
        detail::task_progress(control, "resource-output-record", n + 1, records.size());
    }
    need(writer.at == output.size(), "internal final extent mismatch");
    detail::task_progress(control, "resource-output-complete", records.size(), records.size());
    return output;
}
} // namespace diffzilla
