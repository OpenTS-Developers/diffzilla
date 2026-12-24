#pragma once
#include "constant_ranges.hpp"
#include "diff_image_mode.hpp"
#include "diff_project.hpp"
#include "diffzilla/edit.hpp"
#include "json.hpp"

namespace diffzilla::detail { struct MappingRecordDigests; }

namespace diffzilla::diff {
// Captured while image mode has the actual paired inputs. No COFF coordinates
// or display names are used to recover an original identity later.
std::uint64_t owner_move_validation_work() noexcept;
struct CreateModuleScore {
    std::array<std::optional<double>, 4> percentages;
    bool complete = false, confirmed = false;
};
struct CreateModuleSymbol {
    StableId symbol, pair;
    std::string name, object_name, state;
    Rva start; // Of the jump tables in front of the function, if it has a lead.
    std::uint64_t size = 0;
    std::uint32_t lead = 0;
    ExtentSource extent = ExtentSource::Unknown;
    Storage storage = Storage::Data;
    bool code = false, comdat = false, complete = false, captured = false;
    // Paired by name or by a saved pair: not an emission of a folded function and not a replicated copy.
    bool ordinary = true;
    // External in your object, so no other object of the original can define the name.
    bool external = false;
    std::size_t definition = 0;
    CreateModuleScore score;
    std::vector<Reference> fields;
    std::vector<DiffMask> masks;
    // For data that is not BSS: each of your address fields against the original's bytes.
    std::vector<diffzilla::detail::DataFieldEvidence> data_fields;
    // A static that several of your objects have, and the definitions of this object that show it is this one's.
    bool shared_static = false;
    std::vector<std::size_t> used_by;
    Rva entry() const noexcept { return Rva{start.value + lead}; }
};
struct CreateModuleInput {
    std::string key, path, identity, member, content_sha256, result_sha256, problem;
    StableId module, unit;
    ImageObjectStamp stamp;
    std::filesystem::path file;
    std::optional<std::size_t> retained_index;
    bool ambiguous = false;
    std::shared_ptr<const std::vector<CreateModuleSymbol>> captured_symbols;
    // Where references of its functions and data put its constants without a name.
    std::shared_ptr<const std::vector<ConstantPlace>> constants;
    std::span<const CreateModuleSymbol> symbols() const noexcept
    {
        return captured_symbols ? std::span<const CreateModuleSymbol>(*captured_symbols) : std::span<const CreateModuleSymbol>{};
    }
};
std::size_t create_module_symbol_bytes(const std::vector<CreateModuleSymbol>&);
// A file that the comparison has not read. Its symbols are unknown, so any of them can be in the original.
struct CreateModuleUnreadable {
    enum class Reason { Unreadable, Writing, Missing };
    std::filesystem::path file;
    ImageObjectStamp stamp;
    Reason reason = Reason::Unreadable;
};
struct CreateModuleIndex;
struct ReferenceLink;
struct CreateModuleCapture {
    std::size_t retained_bytes = 0;
    ProjectReadView source;
    std::string image_sha256, records_sha256;
    std::size_t record_digests_reused = 0;
    std::shared_ptr<const detail::MappingRecordDigests> record_digests;
    ImageModeOptions comparison;
    std::vector<CreateModuleInput> objects;
    std::vector<CreateModuleUnreadable> unreadable;
    std::shared_ptr<const CreateModuleIndex> index;
};
void capture_create_module_record_digests(CreateModuleCapture&, const CreateModuleCapture* previous,
                                          const NativeTaskControl*);
void index_create_module_capture(CreateModuleCapture&, const NativeTaskControl*);
// The links to constants without a name, for the objects that have them.
void capture_create_module_constants(CreateModuleCapture&, std::span<const ReferenceLink>, std::uint32_t image_base);
// Retained plan payloads in this process, for resource receipts.
std::size_t create_module_live_plan_bytes() noexcept;
// Test-only injection of an exhausted planner; normal calls derive the bound from the functions.
void set_create_module_layout_rounds_for_testing(std::optional<std::size_t>) noexcept;
struct CreateModulePlanData;
// Full runs the score trial that fills each row's after score. CountOnly runs none: it counts the rows a review
// would offer, for a menu text, and its plan cannot be selected from or applied. Stored is Full for a comparison a
// preview stored earlier: an object that changed since is planned as compared, so the plan is the preview's again,
// and selecting or applying it leaves that object alone.
enum class CreateModulePreview { Full, CountOnly, Stored };
class CreateModulePlan {
public:
    bool valid() const noexcept { return bool(data_); }
    const std::string& digest() const;
    const nlohmann::json& preview() const;
    std::size_t retained_bytes() const;
    std::size_t work() const;
private:
    std::shared_ptr<const CreateModulePlanData> data_;
    friend CreateModulePlan plan_create_module(const ProjectReadView&, const PeImage&, const ImageInputSnapshot&,
                                               std::span<const std::string>, const NativeTaskControl*, std::string_view,
                                               CreateModulePreview);
    friend CreateModulePlan select_create_module_symbols(const ProjectReadView&, const PeImage&, const CreateModulePlan&,
                                                        std::span<const StableId>, const NativeTaskControl*, std::string_view, bool);
    friend CreateModulePlan current_create_module_plan(const ProjectReadView&, const PeImage&, const CreateModulePlan&, const NativeTaskControl*, bool);
    friend bool apply_create_module(ProjectEditor&, const PeImage&, const CreateModulePlan&, const NativeTaskControl*);
    friend void install_create_module(Project&, const PeImage&, const CreateModulePlan&, const NativeTaskControl*);
    friend std::string create_module_preview_changed(const ProjectReadView&, const CreateModulePlan&, std::string_view);
};
ImageModeReport collect_create_module(const ProjectReadView&, const PeImage&, ImageModeOptions,
                                       const NativeTaskControl* = nullptr);
// The digest of the live mapping records that a preview is checked against before it is applied.
std::string create_module_mapping_digest(const ProjectReadView&);
// The same, from create_module_records_digest of this mapping, so a caller that needs both hashes the records once.
std::string create_module_mapping_digest(const ProjectReadView&, const std::string& records);
// The live mapping records alone, without the saved files' digest, the settings files or the project path, so that a
// refusal can say whether the mapping or only the settings changed.
std::string create_module_records_digest(const ProjectReadView&);
// Empty keys means all captured objects. Planning and applying read no objects.
CreateModulePlan plan_create_module(const ProjectReadView&, const PeImage&, const ImageInputSnapshot&,
                                    std::span<const std::string> keys = {}, const NativeTaskControl* = nullptr,
                                    std::string_view only_symbol = {},
                                    CreateModulePreview mode = CreateModulePreview::Full);
CreateModuleScore create_module_score(const nlohmann::json&);
CreateModulePlan select_create_module_symbols(const ProjectReadView&, const PeImage&, const CreateModulePlan&,
                                             std::span<const StableId>, const NativeTaskControl* = nullptr,
                                             std::string_view expected_digest = {}, bool omit_changed_objects = false);
// Empty while the project is as the preview saw it. Otherwise one sentence that says what changed since (the project
// path, the settings files or the mapping) and ends with "<step> Create module again.", where step is Preview or
// Review.
std::string create_module_preview_changed(const ProjectReadView&, const CreateModulePlan&,
                                          std::string_view step = "Preview");
// Recheck stamps without changing the reviewed records; omit whole changed objects. An apply that nobody chose rows for
// also omits each new module without a ticked row, which would be empty.
CreateModulePlan current_create_module_plan(const ProjectReadView&, const PeImage&, const CreateModulePlan&, const NativeTaskControl* = nullptr,
                                            bool omit_empty_modules = false);
bool apply_create_module(ProjectEditor&, const PeImage&, const CreateModulePlan&, const NativeTaskControl* = nullptr);
// For a service's disposable, sealed bulk draft; the caller owns atomic adoption.
void install_create_module(Project&, const PeImage&, const CreateModulePlan&, const NativeTaskControl* = nullptr);
// Explicit owner move using a captured original stable ID. The caller owns atomic adoption.
void validate_symbol_owner_move(const Project&, Project&, const PeImage&, const NativeTaskControl* = nullptr);
std::vector<std::string> install_symbol_owner(Project&,const PeImage&,const ImageInputSnapshot&,std::string_view object,std::string_view symbol,const NativeTaskControl* = nullptr);
bool move_symbol_owner(ProjectEditor&, const PeImage&, const ImageInputSnapshot&, std::string_view object,
                       std::string_view symbol, const NativeTaskControl* = nullptr,
                       std::vector<std::string>* warnings = nullptr);
} // namespace diffzilla::diff
