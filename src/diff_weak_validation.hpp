#pragma once
#include "diff_project.hpp"
#include "weak_decision_index.hpp"
namespace diffzilla::diff
{
struct WeakRecordCapture {
    std::size_t primary = 0, fallback = 0;
    std::uint64_t primary_offset = 0;
};
struct MappedWeakFallback {
    WeakFallbackKind kind = WeakFallbackKind::Symbol;
    std::string name;
    Rva rva;
};
// Exact record indexes into an immutable Object. No borrowed record pointers,
// inferred linker address, namespace lookup or whole-unit match is returned.
WeakRecordCapture capture_weak_record(const Object&, std::size_t, const NativeTaskControl* = nullptr);
MappedWeakFallback capture_weak_fallback(const ProjectReadView&, const PeImage&, const Object&,
                                         const WeakRecordCapture&, std::string_view exact_id,
                                         const NativeTaskControl* = nullptr);
void validate_weak_declaration_choices(const ProjectReadView&, const detail::WeakDecisionIndex&,
                                       const WeakExternalDeclaration&, const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
