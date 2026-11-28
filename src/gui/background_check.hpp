#pragma once
#include <string_view>
#include <vector>

namespace diffzilla { struct Project; class PeImage; struct NativeTaskControl; struct Diagnostic; }
namespace diffzilla::gui {
struct DiagnosticEntry;
// Pure work on retained immutable inputs; no Session, Worker or shared cache access.
std::vector<DiagnosticEntry> present_check_diagnostics(const Project&, std::vector<diffzilla::Diagnostic>, const NativeTaskControl*);
std::vector<DiagnosticEntry> run_project_check(const Project&, const PeImage*, std::string_view module, const NativeTaskControl*);
} // namespace diffzilla::gui
