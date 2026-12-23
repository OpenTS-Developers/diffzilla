#include "diffzilla/reference_aliases.hpp"
#include "diff_image_mode.hpp"
#include "diff_project.hpp"
#include "diff_project_bytes.hpp"
#include "diff_project_weak.hpp"
#include "diff_rebuilt_input.hpp"
#include "diffzilla/diff_generated.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/task.hpp"
#include "diffzilla/weak.hpp"
#include "json.hpp"
#include "text_format.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>

namespace diffzilla
{
namespace
{
using Status = ReferenceAliasStatus;
std::string path_text(const std::filesystem::path& path)
{
    const auto bytes = path.generic_u8string();
    return {bytes.begin(), bytes.end()};
}
bool object_file(const std::filesystem::path& path)
{
    auto extension = path_text(path.extension());
    for (auto& c : extension)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return extension == ".obj";
}
// The library aliases of the mapping. Validation gives one name one default.
struct Aliases {
    std::map<std::string_view, const WeakExternalDeclaration*> by_id, by_name; // by_name has the record with the lowest ID.
    std::set<std::uint32_t> addresses;                                         // Of the defaults.
    std::set<std::string_view> defaults;
    explicit Aliases(const WeakExternalModel& weak)
    {
        for (const auto& d : weak.declarations) {
            if (!d.link_visible) continue;
            by_id.emplace(d.id, &d);
            auto [at, added] = by_name.emplace(d.name, &d);
            if (!added && d.id < at->second->id) at->second = &d;
            addresses.insert(d.fallback_rva.value);
            defaults.insert(d.fallback_name);
        }
    }
    std::string name(const StableId& id) const
    {
        const auto at = by_id.find(id);
        return at == by_id.end() ? std::string{} : at->second->name;
    }
};
// A mapped function and the rows inside it. Several symbols can start at its address.
struct Function {
    std::vector<const ProjectSymbol*> symbols;
    std::vector<std::size_t> rows;
};
class Planner
{
  public:
    Planner(const ProjectReadView& model, const PeImage& image, const ReferenceAliasOptions& options, const NativeTaskControl* control)
        : model_(model), image_(image), options_(options), control_(control), weak_(weak_externals(model, {}, control)), aliases_(weak_)
    {
    }
    ReferenceAliasPlan run()
    {
        if (model_.image().sha256 != image_.sha256()) throw ValidationError("reference-aliases needs the mapping's original image");
        if (aliases_.by_id.empty()) return std::move(plan_);
        collect();
        if (plan_.rows.empty()) return std::move(plan_);
        read_definitions();
        for (auto& [module, functions] : modules_) compare_module(module, functions);
        for (std::size_t n = 0; n < plan_.rows.size(); ++n) decide(plan_.rows[n], *references_[n]);
        if (!plan_.unread.empty()) {
            plan_.operations.clear();
            for (auto& row : plan_.rows) row.applied = false;
        }
        std::ranges::sort(plan_.rows, {}, [](const auto& row) { return std::tie(row.module, row.source.value, row.reference); });
        return std::move(plan_);
    }

  private:
    static void skip(ReferenceAliasRow& row, std::string reason) { row.reason = std::move(reason); }

    void collect()
    {
        std::unordered_map<std::string_view, const ProjectSymbol*> targets;
        std::unordered_map<std::string_view, std::vector<const ProjectSymbol*>> functions;
        std::unordered_map<std::string_view, const Contribution*> owners;
        std::unordered_map<std::string_view, std::string_view> names;
        for (const auto& symbol : model_.symbols()) {
            detail::task_checkpoint(control_);
            if (!symbol.rva) continue;
            if (aliases_.addresses.contains(symbol.rva->value)) targets.emplace(symbol.id, &symbol);
            if (symbol.kind == SymbolKind::Function) functions[symbol.contribution_id].push_back(&symbol);
        }
        for (auto& [owner, rows] : functions) std::ranges::stable_sort(rows, {}, [](const auto* s) { return s->rva->value; });
        for (const auto& owner : model_.contributions()) owners.emplace(owner.id, &owner);
        for (const auto& module : model_.modules()) names.emplace(module.id, module.name);
        std::set<std::string_view> weak, chosen;
        for (const auto& projection : weak_.projections) weak.insert(projection.reference_id);
        for (const auto& choice : model_.fold_choices()) chosen.insert(choice.reference_id);
        std::map<std::pair<StableId, std::uint32_t>, Function> found;
        for (const auto& reference : model_.references()) {
            detail::task_checkpoint(control_);
            if (reference.state != ReferenceState::Accepted) continue;
            const auto target = targets.find(reference.target_id);
            const auto owner = owners.find(reference.contribution_id);
            if (target == targets.end() || owner == owners.end()) continue;
            if (!options_.module.empty() && owner->second->module_id != options_.module) continue;
            ReferenceAliasRow row;
            row.reference = reference.id;
            row.module_id = owner->second->module_id;
            row.module = std::string(names[row.module_id]);
            row.source = reference.source;
            row.target = target->second->name;
            row.recorded_id = reference.alias_id;
            row.recorded = aliases_.name(reference.alias_id);
            const auto source = reference.source.value;
            const auto& symbols = functions[reference.contribution_id];
            auto at = std::ranges::upper_bound(symbols, source, {}, [](const auto* s) { return s->rva->value; });
            const auto end = at;
            while (at != symbols.begin() && (at == end || (*(at - 1))->rva == (*at)->rva)) --at;
            const bool inside = at != end && (!(*at)->size || std::uint64_t(source) + 4 <= std::uint64_t((*at)->rva->value) + *(*at)->size);
            if (inside) {
                row.function = (*at)->id;
                row.function_name = (*at)->name;
                row.offset = source - (*at)->rva->value;
            }
            const bool folded = std::ranges::any_of(model_.fold_groups(), [&](const FoldGroup& g) {
                return source >= g.start.value && source < std::uint64_t(g.start.value) + g.size;
            });
            if (weak.contains(reference.id)) skip(row, "a weak reference decides the name");
            else if (chosen.contains(reference.id)) skip(row, "a fold choice decides the name");
            else if (folded) skip(row, "in a folded function, which several objects can have a copy of");
            else if (owner->second->kind != SectionKind::Code) skip(row, "not in an instruction");
            else if (!inside) skip(row, "no function in the mapping covers it");
            else {
                auto& function = found[{row.module_id, (*at)->rva->value}];
                if (function.symbols.empty()) function.symbols.assign(at, end);
                function.rows.push_back(plan_.rows.size());
            }
            plan_.rows.push_back(std::move(row));
            references_.push_back(&reference);
        }
        for (auto& [key, function] : found) modules_[key.first].push_back(std::move(function));
    }

    // Which alias names an object of the build defines: a link then uses that definition and not the library's alias.
    void read_definitions()
    {
        std::set<std::filesystem::path> files;
        const auto root = options_.rebuilt_root;
        if (root) {
            if (!std::filesystem::is_directory(*root)) throw ValidationError("The rebuilt root is not a folder");
            for (const auto& entry : std::filesystem::recursive_directory_iterator(*root)) {
                detail::task_checkpoint(control_);
                if (entry.is_regular_file() && object_file(entry.path())) files.insert(entry.path().lexically_normal());
            }
        }
        const auto configured = [&](std::string_view unit) {
            std::error_code error;
            if (const auto file = diff::configured_object_path(model_, unit, root); file && std::filesystem::is_regular_file(*file, error))
                files.insert(file->lexically_normal());
        };
        std::set<std::string_view> explicit_modules;
        for (const auto& unit : model_.comparison_units()) {
            explicit_modules.insert(unit.module_id);
            configured(unit.id);
        }
        for (const auto& module : model_.modules())
            if (!explicit_modules.contains(module.id)) configured(module.id);
        for (const auto& file : files) {
            detail::task_checkpoint(control_);
            try {
                const auto object = diff::load_coff(file, {}, control_);
                for (const auto& symbol : object.symbols())
                    if (const auto alias = aliases_.by_name.find(symbol.name); alias != aliases_.by_name.end()
                        && diff::defines_apart_from(object, symbol.name, alias->second->fallback_name))
                        defined_.try_emplace(symbol.name, path_text(file));
            } catch (const ValidationError& error) {
                plan_.unread.push_back(path_text(file) + ": " + error.what());
            }
        }
    }

    diff::SymbolInput capture(const ProjectSymbol& symbol)
    {
        return diff::project_symbol_input(model_, image_, listing_, symbol.id, {}, control_, true, {}, diff::ProjectCaptureLimits::batch(),
                                          nullptr, replicas_.get(), nullptr, &bytes_, nullptr, &reads_);
    }

    void compare_module(const StableId& module, std::vector<Function>& functions)
    {
        const auto all = [&](const std::string& reason) {
            for (const auto& function : functions)
                for (const auto row : function.rows) skip(plan_.rows[row], reason);
        };
        std::map<StableId, std::optional<diff::RebuiltInput>> objects; // By unit. Nothing for one without an object.
        bool missing = false;
        if (model_.required_features().contains("replicated-definitions") && !replicas_) try {
            replicas_ = diff::project_replica_routes(model_, image_, control_);
        } catch (const ValidationError& error) {
            all(error.what());
            return;
        }
        for (const auto& function : functions) {
            detail::task_checkpoint(control_);
            std::string reason = "your object has no function that pairs with it";
            bool compared = false;
            for (const auto* symbol : function.symbols) {
                try {
                    auto target = capture(*symbol);
                    const auto unit = diff::symbol_unit(model_, target);
                    const auto file = diff::configured_object_path(model_, unit, options_.rebuilt_root);
                    auto object = objects.find(unit);
                    if (object == objects.end()) {
                        std::error_code error;
                        object = objects.emplace(unit, std::nullopt).first;
                        if (file && std::filesystem::is_regular_file(*file, error)) {
                            object->second = diff::capture_rebuilt_input(*file, {}, control_, {.object = diff::object_limits(model_.toolchain())});
                            ++plan_.objects;
                        }
                    }
                    if (!object->second) {
                        reason = "no object";
                        plan_.relocations_without_object += function.rows.size();
                        missing = true;
                        break;
                    }
                    const auto pair = diff::image_symbol_pair(model_, object->second->object, target, *file, control_);
                    if (!pair) continue;
                    compare(function, std::move(target), object->second->object, *pair);
                    compared = true;
                    break;
                } catch (const TaskCancelled&) {
                    throw;
                } catch (const ValidationError& error) {
                    reason = error.what();
                }
            }
            if (!compared)
                for (const auto row : function.rows) skip(plan_.rows[row], reason);
        }
        plan_.modules_without_object += missing;
        (void)module;
    }

    void compare(const Function& function, diff::SymbolInput target, const diff::Object& object, const diff::SymbolPair& pair)
    {
        auto base = diff::read_paired_rebuilt_symbol(object, pair.index, target, control_);
        diff::annotate_generated_symbol(base, model_.toolchain(), control_);
        diff::resolve_reference_addresses(base, model_, control_, diff::reference_unit(model_, target),
                                          [&](std::string_view name, std::string_view) { return defined_.contains(name); });
        (void)diff::trim_fill(target, base, true, model_.toolchain(), control_);
        diff::CompareOptions options;
        options.toolchain = model_.toolchain();
        const auto result = diff::compare(target, base, options, control_);
        ++plan_.functions;
        std::set<std::uint32_t> matched;
        for (const auto index : function.rows) {
            auto& row = plan_.rows[index];
            const auto& reference = *references_[index];
            if (!result.compared_to_end()) {
                skip(row, "the comparison is not complete" + (result.diagnostics.empty() ? std::string{} : ": " + result.diagnostics.front()));
                continue;
            }
            const auto original = std::ranges::find(target.references, reference.id, &diff::Reference::native_id);
            const auto place = std::ranges::find(result.name_operands, *row.offset, &diff::NameOperand::original_offset);
            const auto at = [&](std::uint32_t offset) { return std::ranges::find(base.references, offset, &diff::Reference::offset); };
            if (original == target.references.end() || place == result.name_operands.end()) {
                const auto same = at(*row.offset);
                skip(row, same != base.references.end() && same->weak_target ? "your object refers to a weak external" : "no aligned instruction");
                continue;
            }
            const auto yours = at(place->base_offset);
            if (yours == base.references.end()) { skip(row, "no aligned instruction"); continue; }
            matched.insert(yours->offset);
            row.your_offset = yours->offset;
            row.your_name = yours->target_name;
            read(row, reference, *original, *yours, place->original_address);
        }
        for (const auto& field : base.references)
            if (!field.assembled_branch && !matched.contains(field.offset)
                && (aliases_.by_name.contains(field.target_name) || aliases_.defaults.contains(field.target_name)))
                ++plan_.unmatched;
    }

    // What your object's field at the aligned place says about the relocation.
    void read(ReferenceAliasRow& row, const ProjectReference& reference, const diff::Reference& original, const diff::Reference& yours,
              std::uint64_t address)
    {
        if (yours.type != original.type || yours.width != original.width) { skip(row, "your relocation has another kind"); return; }
        if (yours.addend != reference.addend) { skip(row, "your relocation has another addend"); return; }
        if (original.native_target != reference.target_id) { skip(row, "another record decides the name"); return; }
        const auto observed = original.target_address ? std::int64_t(*original.target_address) + reference.addend : -1;
        if (observed != static_cast<std::int64_t>(address)
            || (reference.observed_target && std::uint64_t(image_.image_base()) + reference.observed_target->value != address)) {
            skip(row, "the original's bytes point at another address than the relocation");
            return;
        }
        const auto alias = aliases_.by_name.find(yours.target_name);
        if (alias == aliases_.by_name.end()) {
            if (yours.target_name == row.target) row.status = Status::OwnName;
            else skip(row, "your object refers to " + yours.target_name + ", which is no library alias");
            return;
        }
        const auto& declaration = *alias->second;
        if (const auto definition = defined_.find(declaration.name); definition != defined_.end()) {
            skip(row, definition->second + " defines " + declaration.name);
            return;
        }
        if (!yours.coff_undefined_external) { skip(row, "your object defines " + declaration.name); return; }
        if (declaration.fallback_id != reference.target_id) {
            skip(row, declaration.name + " is an alias of " + declaration.fallback_name + " (" + declaration.fallback_id + "), and the target is "
                          + row.target + " (" + reference.target_id + ")");
            return;
        }
        row.alias = declaration.name;
        row.alias_id = row.recorded == declaration.name ? row.recorded_id : declaration.id;
        row.status = Status::Set;
    }

    void decide(ReferenceAliasRow& row, const ProjectReference& reference)
    {
        if (row.status == Status::Skipped) return;
        const bool same_place = row.offset == row.your_offset;
        if (row.recorded == row.alias) {
            if (!row.alias.empty()) row.status = Status::Recorded;
            return;
        }
        if (!row.recorded.empty()) {
            row.status = Status::Differs;
            row.applied = options_.replace && same_place;
        } else {
            row.status = same_place ? Status::Set : Status::Suggested;
            row.applied = same_place;
        }
        if (!row.applied) return;
        RelocationPatch patch;
        patch.alias_id = row.alias_id;
        plan_.operations.emplace_back(RelocationOperation{reference.id, EditMode::Update, std::move(patch)});
    }

    const ProjectReadView& model_;
    const PeImage& image_;
    const ReferenceAliasOptions& options_;
    const NativeTaskControl* control_;
    WeakExternalModel weak_;
    Aliases aliases_;
    ReferenceAliasPlan plan_;
    std::vector<const ProjectReference*> references_; // Of plan_.rows, until they are sorted.
    std::map<StableId, std::vector<Function>> modules_;
    std::map<std::string, std::string, std::less<>> defined_; // Alias name, and the object that defines it.
    // One of each for the whole run.
    Listing listing_{model_, &image_};
    diff::ProjectByteCache bytes_;
    diff::ProjectWeakReads reads_;
    std::shared_ptr<const diff::ProjectReplicaRoutes> replicas_;
};
std::string counted(std::size_t count, std::string_view one) { return std::to_string(count) + " " + std::string(one) + (count == 1 ? "" : "s"); }
} // namespace

std::string_view reference_alias_status(ReferenceAliasStatus status) noexcept
{
    switch (status) {
    case Status::Set: return "set";
    case Status::Recorded: return "recorded";
    case Status::OwnName: return "own-name";
    case Status::Differs: return "differs";
    case Status::Suggested: return "suggested";
    case Status::Skipped: return "skipped";
    }
    return "skipped";
}

ReferenceAliasPlan plan_reference_aliases(const ProjectReadView& model, const PeImage& image, const ReferenceAliasOptions& options,
                                          const NativeTaskControl* control)
{
    return Planner(model, image, options, control).run();
}

std::string reference_aliases_report(const ReferenceAliasPlan& plan, std::uint32_t image_base)
{
    std::ostringstream out;
    struct Group { std::string target; std::size_t count = 0; std::set<std::string_view> modules; };
    std::map<std::string, Group> set;
    std::map<Status, std::vector<const ReferenceAliasRow*>> rows;
    for (const auto& row : plan.rows) {
        if (row.status == Status::Set) {
            auto& group = set[row.alias];
            group.target = row.target;
            ++group.count;
            group.modules.insert(row.module_id);
        }
        rows[row.status].push_back(&row);
    }
    for (const auto& [alias, group] : set)
        out << "set " << alias << " (alias of " << group.target << "): " << counted(group.count, "relocation") << " in "
            << counted(group.modules.size(), "module") << '\n';
    out << "already recorded: " << rows[Status::Recorded].size() << '\n';
    const auto list = [&](Status status, std::string_view heading, const auto& detail) {
        out << heading << ": " << rows[status].size() << '\n';
        for (const auto* row : rows[status]) {
            out << "  " << row->module << "  " << (row->function_name.empty() ? "(no function)" : row->function_name) << "  "
                << detail::hex(std::uint64_t(image_base) + row->source.value);
            if (row->offset && row->your_offset && row->offset != row->your_offset)
                out << " (+" << detail::hex(*row->offset) << ", yours +" << detail::hex(*row->your_offset) << ')';
            out << "  " << detail(*row) << "  [" << row->reference << "]\n";
        }
    };
    list(Status::OwnName, "own name", [](const auto& row) { return row.target; });
    list(Status::Differs, "differs from the recorded alias", [](const auto& row) {
        return "recorded " + row.recorded + ", your object uses " + row.your_name + (row.applied ? " (replaced)" : "");
    });
    list(Status::Suggested, "suggested, not applied", [](const auto& row) { return row.alias + " [" + row.alias_id + "]"; });
    list(Status::Skipped, "skipped", [](const auto& row) { return row.reason; });
    if (plan.relocations_without_object)
        out << counted(plan.relocations_without_object, "relocation") << " in " << counted(plan.modules_without_object, "module")
            << " without an object\n";
    if (plan.unmatched)
        out << counted(plan.unmatched, "reference") << " in the compared functions of your objects without a relocation in the mapping to match\n";
    for (const auto& file : plan.unread) out << "cannot read " << file << '\n';
    if (!plan.unread.empty()) out << "Nothing is applied: an object that cannot be read may define an alias name\n";
    return out.str();
}

std::string reference_aliases_json(const ReferenceAliasPlan& plan, std::uint32_t image_base, std::string_view change)
{
    using Json = nlohmann::ordered_json;
    const auto text = [](const std::string& value) { return value.empty() ? Json(nullptr) : Json(value); };
    const auto number = [](const std::optional<std::uint32_t>& value) { return value ? Json(*value) : Json(nullptr); };
    auto rows = Json::array();
    for (const auto& row : plan.rows)
        rows.push_back({{"relocation", row.reference}, {"module_id", row.module_id}, {"module", row.module}, {"function_id", text(row.function)},
                        {"function", text(row.function_name)}, {"address", std::uint64_t(image_base) + row.source.value},
                        {"offset", number(row.offset)}, {"your_offset", number(row.your_offset)}, {"target", row.target},
                        {"your_name", text(row.your_name)}, {"recorded_alias_id", text(row.recorded_id)}, {"alias_id", text(row.alias_id)},
                        {"alias", text(row.alias)}, {"status", reference_alias_status(row.status)}, {"applied", row.applied},
                        {"reason", text(row.reason)}});
    const Json document{{"relocations", std::move(rows)}, {"unread_objects", plan.unread}, {"modules_without_object", plan.modules_without_object},
                        {"relocations_without_object", plan.relocations_without_object}, {"unmatched_references", plan.unmatched},
                        {"objects_read", plan.objects}, {"functions_compared", plan.functions},
                        {"change", change.empty() ? Json(nullptr) : Json(change)}};
    return document.dump(2, ' ', false, Json::error_handler_t::replace) + '\n';
}
} // namespace diffzilla
