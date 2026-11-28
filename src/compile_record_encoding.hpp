#pragma once
#include "diffzilla/task.hpp"
#include "process_runner.hpp"
#include <limits>
#include <type_traits>
namespace diffzilla::build::record_detail
{
inline void require(bool condition)
{
    if (!condition)
        throw std::invalid_argument("Malformed or over-budget local build record");
}
class Writer
{
  public:
    Writer(std::string_view prefix, std::size_t limit, std::stop_token stop) : limit_(limit), stop_(stop)
    {
        raw(prefix);
    }
    void raw(std::string_view bytes)
    {
        require(bytes.size() <= limit_ && data_.size() <= limit_ - bytes.size());
        for (std::size_t at = 0; at < bytes.size(); at += 65536) {
            checkpoint();
            data_.append(bytes.substr(at, 65536));
        }
    }
    void integer(std::uint64_t n)
    {
        char bytes[8];
        for (unsigned i = 0; i < 8; ++i)
            bytes[i] = static_cast<char>((n >> (i * 8)) & 255);
        raw({bytes, 8});
    }
    void blob(std::string_view value)
    {
        integer(value.size());
        raw(value);
    }
    void native(const detail::ProcessString& value)
    {
        integer(value.size());
        require(value.size() <= (limit_ - data_.size()) / sizeof(detail::ProcessString::value_type));
        for (std::size_t i = 0; i < value.size(); ++i) {
            if ((i & 4095) == 0)
                checkpoint();
            using Unit = std::make_unsigned_t<detail::ProcessString::value_type>;
            const auto n = static_cast<Unit>(value[i]);
            for (unsigned b = 0; b < sizeof(Unit); ++b)
                data_.push_back(static_cast<char>((n >> (b * 8)) & 255));
        }
    }
    std::string finish()
    {
        checkpoint();
        return std::move(data_);
    }

  private:
    void checkpoint() const
    {
        if (stop_.stop_requested())
            throw TaskCancelled{};
    }
    std::string data_;
    std::size_t limit_;
    std::stop_token stop_;
};
class Reader
{
  public:
    Reader(std::string_view data, std::stop_token stop) : data_(data), stop_(stop) {}
    std::string_view raw(std::size_t count)
    {
        checkpoint();
        require(count <= data_.size() - at_);
        const auto result = data_.substr(at_, count);
        at_ += count;
        return result;
    }
    void prefix(std::string_view expected) { require(raw(expected.size()) == expected); }
    std::uint64_t integer(std::uint64_t maximum = std::numeric_limits<std::uint64_t>::max())
    {
        const auto bytes = raw(8);
        std::uint64_t value = 0;
        for (unsigned i = 0; i < 8; ++i)
            value |= std::uint64_t(static_cast<unsigned char>(bytes[i])) << (8 * i);
        require(value <= maximum);
        return value;
    }
    std::string_view view(std::size_t maximum)
    {
        const auto count = integer(maximum);
        return raw(static_cast<std::size_t>(count));
    }
    std::string blob(std::size_t maximum) { return std::string(view(maximum)); }
    detail::ProcessString native(std::size_t maximum)
    {
        using Unit = std::make_unsigned_t<detail::ProcessString::value_type>;
        const auto count = static_cast<std::size_t>(integer(maximum));
        require(count <= (data_.size() - at_) / sizeof(Unit));
        const auto bytes = raw(count * sizeof(Unit));
        detail::ProcessString result(count, 0);
        for (std::size_t i = 0; i < count; ++i) {
            if ((i & 4095) == 0)
                checkpoint();
            Unit value = 0;
            for (unsigned b = 0; b < sizeof(Unit); ++b)
                value |= static_cast<Unit>(static_cast<unsigned char>(bytes[i * sizeof(Unit) + b])) << (8 * b);
            result[i] = static_cast<detail::ProcessString::value_type>(value);
        }
        return result;
    }
    std::filesystem::path path(std::size_t maximum)
    {
        auto value = native(maximum);
        require(value.find(detail::ProcessString::value_type{}) == value.npos);
        return std::filesystem::path(std::move(value));
    }
    void end()
    {
        checkpoint();
        require(at_ == data_.size());
    }

  private:
    void checkpoint() const
    {
        if (stop_.stop_requested())
            throw TaskCancelled{};
    }
    std::string_view data_;
    std::size_t at_ = 0;
    std::stop_token stop_;
};
} // namespace diffzilla::build::record_detail
