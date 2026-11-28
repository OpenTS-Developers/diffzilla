#pragma once

#include <map>
#include <memory>
#include <string>
#include <utility>

namespace diffzilla {
namespace detail { struct ProjectOriginFilesAccess; }

// Immutable loaded bytes shared by Project values. Public map inputs are copied
// even when passed as rvalues: an escaped mutable alias must not change a revision.
// Serialization and transaction code request an explicit mutable materialization.
class ProjectOriginFiles {
public:
    using Map = std::map<std::string, std::string>;
    using value_type = Map::value_type;
    using const_iterator = Map::const_iterator;

    ProjectOriginFiles() noexcept = default;
    ProjectOriginFiles(const ProjectOriginFiles&) noexcept = default;
    ProjectOriginFiles(ProjectOriginFiles&&) noexcept = default;
    ProjectOriginFiles& operator=(const ProjectOriginFiles&) noexcept = default;
    ProjectOriginFiles& operator=(ProjectOriginFiles&&) noexcept = default;
    explicit ProjectOriginFiles(const Map& values)
        : values_(values.empty() ? nullptr : std::make_shared<const Map>(values)) {}
    ProjectOriginFiles& operator=(const Map& values)
    {
        ProjectOriginFiles replacement(values);
        values_.swap(replacement.values_);
        return *this;
    }

    const Map& view() const
    {
        static const Map empty;
        return values_ ? *values_ : empty;
    }
    Map materialize() const { return view(); }
    bool empty() const noexcept { return !values_; }
    std::size_t size() const noexcept { return values_ ? values_->size() : 0; }
    bool has_storage() const noexcept { return static_cast<bool>(values_); }
    const_iterator begin() const { return view().begin(); }
    const_iterator end() const { return view().end(); }
    const_iterator find(const std::string& path) const { return view().find(path); }
    bool contains(const std::string& path) const { return values_ && values_->contains(path); }
    const std::string& at(const std::string& path) const { return view().at(path); }
    // Replaces this value with the empty origin; retained owners are unaffected.
    void clear() noexcept { values_.reset(); }

    friend bool operator==(const ProjectOriginFiles& a, const ProjectOriginFiles& b)
    {
        if (a.values_ == b.values_) return true;
        if (!a.values_ || !b.values_) return false;
        return *a.values_ == *b.values_;
    }
    friend bool operator==(const ProjectOriginFiles& a, const Map& b)
    {
        return a.values_ ? *a.values_ == b : b.empty();
    }
    friend bool operator==(const Map& a, const ProjectOriginFiles& b) { return b == a; }

private:
    explicit ProjectOriginFiles(std::shared_ptr<const Map> values) noexcept : values_(std::move(values)) {}
    std::shared_ptr<const Map> values_;
    friend struct detail::ProjectOriginFilesAccess;
};

} // namespace diffzilla
