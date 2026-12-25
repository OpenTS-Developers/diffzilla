#include "symbol_page.hpp"
#include "diff_unnamed_data.hpp"
#include "diff_repeated_bases.hpp"
#include "diff_workspace.hpp"
#include "project_page.hpp"
#include "pair_picker_dialog.hpp"
#include "name_review.hpp"
#include "../replicated_group_review.hpp"
#include "apply_names_dialog.hpp"
#include "archive_member_dialog.hpp"
#include "build_compile_picker.hpp"
#include "build_panel.hpp"
#include "diff_chrome.hpp"
#include "diff_image_store.hpp"
#include "diff_mask_editor.hpp"
#include "diff_missing_references.hpp"
#include "diff_name_proposals.hpp"
#include "diff_numbered_links.hpp"
#include "diff_project.hpp"
#include "diff_rebuilt_input.hpp"
#include "diff_replicas.hpp"
#include "diff_report_project.hpp"
#include "diff_rows.hpp"
#include "diff_score_deltas.hpp"
#include "diff_unit_types.hpp"
#include "diffzilla/diff_generated.hpp"
#include "diffzilla/diff_object_settings.hpp"
#include "diffzilla/diff_unified.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "function_diff_view.hpp"
#include "image_locations.hpp"
#include "final_outputs.hpp"
#include "input_settling.hpp"
#include "input_stamp.hpp"
#include "match_scores.hpp"
#include "ordinary_repair_dialog.hpp"
#include "output_read_coordinator.hpp"
#include "project_scores.hpp"
#include "replicated_review_dialog.hpp"
#include "settings_window.hpp"
#include "source_change_watcher.hpp"
#include "symbol_names.hpp"
#include "theme.hpp"
#include "type_build_dialog.hpp"
#include "unit_weak_dialog.hpp"
#include "weak_declaration_dialog.hpp"
#include "weak_removal_dialog.hpp"
#include "weak_repair_dialog.hpp"
#include "x86_decoder.hpp"
#include <QDockWidget>
#include <QInputDialog>
#include <QStandardPaths>
#include <unordered_set>

#include <QAbstractTableModel>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QClipboard>
#include <QEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QHelpEvent>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QScrollBar>
#include <QTabBar>
#include <map>
#include <condition_variable>
#include <mutex>
#include <atomic>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QMouseEvent>
#include <QPainter>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSettings>
#include <QSignalBlocker>
#include <QSplitter>
#include <QStatusBar>
#include <QStyledItemDelegate>
#include <QTableView>
#include <QToolButton>
#include <QToolTip>
#include <QVBoxLayout>
#include <Zydis/Zydis.h>
#include <algorithm>
#include <bit>

namespace diffzilla::gui {
struct ObjectScoreTask {
    using Value=std::shared_ptr<const UnitSymbolScores>;
    explicit ObjectScoreTask(std::function<Value()> compute) : calculate(std::move(compute)) {}
    std::once_flag once;
    std::function<Value()> calculate;
    std::function<void()> before;
    Value value;
    std::exception_ptr error;
    std::atomic_uint calls=0,runs=0;
    Value get() {
        ++calls;
        std::call_once(once,[this] {
            ++runs;
            try { if(before)before();value=calculate(); }
            catch(...) {error=std::current_exception();}
            before={};calculate={};
        });
        if(error)std::rethrow_exception(error);
        return value;
    }
};
namespace {
// The start and end of a long name tell it apart from its neighbours; the middle can go.
QString elide_middle(const QString& value, int characters)
{
    if (value.size() <= characters) return value;
    auto head = (characters - 1) / 2;
    auto tail = characters - 1 - head;
    // A cut between the two halves of a surrogate pair would leave half a character on screen.
    if (head > 0 && value.at(head - 1).isHighSurrogate()) --head;
    if (tail > 0 && value.at(value.size() - tail).isLowSurrogate()) --tail;
    return value.left(head) + QChar(0x2026) + value.right(tail);
}
class BannerCaptionButton final : public QPushButton
{
  public:
    BannerCaptionButton(const QString &caption, const QString &previous_caption, QWidget *parent)
        : QPushButton(caption, parent), previous_caption_(previous_caption)
    {
        setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
    }
    QSize minimumSizeHint() const override
    {
        auto hint = QPushButton::minimumSizeHint();
        const auto metrics = fontMetrics();
        hint.setWidth(std::max(ui::button_min_width,
                               hint.width() + metrics.size(Qt::TextShowMnemonic, previous_caption_).width() -
                                   metrics.size(Qt::TextShowMnemonic, text()).width()));
        return hint;
    }

  private:
    // Preserve the minimum width in saved dock layouts. The preferred width fits the full caption.
    QString previous_caption_;
};
std::string remembered_member(const diff::Archive& archive,std::size_t index,const NativeTaskControl* control)
{
    const auto& member=archive.members()[index];
    for(std::size_t i=0;i<archive.members().size();++i){
        diffzilla::detail::task_checkpoint(control);
        if(i!=index&&archive.members()[i].name==member.name)return "id:"+member.identity;
    }return "name:"+member.name;
}
// The rule a report names by its label.
std::optional<diff::PairingRule> pairing_rule_named(std::string_view label)
{
    using enum diff::PairingRule;
    for (const auto rule : {Explicit, Saved, PackageIdentity, Exact, MsvcAnonymous, ObservedAlias, Link})
        if (diff::pairing_rule_label(rule) == label) return rule;
    return std::nullopt;
}
// The symbols of an object with this name, in order. A name can repeat, so its place among them tells them apart.
std::vector<std::size_t> symbols_named(const diff::Object& object, std::string_view name)
{
    std::vector<std::size_t> found;
    for (std::size_t i = 0; i < object.symbols().size(); ++i)
        if (!object.symbols()[i].section_symbol && object.symbols()[i].name == name) found.push_back(i);
    return found;
}
using diff_rows_detail::line_text;
using diff_rows_detail::side_line;
QString content_score(const diff::Result& physical,bool code_only=false)
{
    const auto value=code_only?diff::code_only_score(physical,false):diff::strict_score(physical,false);
    return value?text(diff::format_percent(*value))+"%":QString("n/a");
}
QString replicated_note(const auto* member)
{
    if(!member)return {};
    const auto role=member->role?QString("the %1 of ").arg(text(diff::replicated_role_name(*member->role))):QString{};
    return QString("Replicated group %1: %2%3, one of %4 copies. %5").arg(text(member->linkage_name),role,
        member->home?QStringLiteral("the home copy"):QStringLiteral("a copy")).arg(member->copies)
        .arg(member->recorded?QStringLiteral("A policy is recorded for the group."):
            QStringLiteral("No policy is recorded, so each copy compares as built separately. Mapping > Review replicated group… reviews it."));
}
QString observed_summary(const diff::SymbolInput* original)
{
    const auto count = original ? observed_reference_count(*original) : 0;
    return count ? " · " + observed_reference_summary(count) : QString{};
}
QString padding_summary(const diff::Result& physical)
{
    if(!physical.policy)return {};
    return " · Counting padding, the match would be "+text(diff::format_percent(physical.strict_percent))+"%.";
}
QString symbol_detail_text(std::string_view detail)
{
    auto value = text(detail);
    value.replace("extent is still unconfirmed", "size unconfirmed");
    return value.replace("extent-unconfirmed", "size unconfirmed");
}
QString symbol_detail_text(const diff::ComparisonAnnotation& note)
{
    const auto message = symbol_detail_text(note.message);
    switch (note.side) {
    case diff::ComparisonAnnotation::Side::Original: return "Original: " + message;
    case diff::ComparisonAnnotation::Side::Object: return "Your object: " + message;
    case diff::ComparisonAnnotation::Side::Neither: return message;
    }
    return message;
}
QString pairing_rule_tip(const diff::SymbolInput& input)
{
    return input.pairing_rule ? "Pairing rule: " + text(diff::pairing_rule_label(*input.pairing_rule)) : QString{};
}
QString mask_summary(const diff::Result& result,const diff::ProjectMaskBinding* binding)
{
    if(!binding || binding->decisions.empty())return {};
    auto message=QString(" · masks %1: original %2 B / your object %3 B")
        .arg(binding->enabled?"on":"off").arg(binding->target.masked_bytes).arg(binding->base.masked_bytes);
    QStringList kinds;
    for(unsigned n=0;n<binding->target.bytes_by_kind.size();++n)
        if(binding->target.bytes_by_kind[n] || binding->base.bytes_by_kind[n])
            kinds.push_back(text(diff_mask_kind_name(static_cast<DiffMaskKind>(n)))+QString(" %1 / %2 B").arg(binding->target.bytes_by_kind[n]).arg(binding->base.bytes_by_kind[n]));
    if(!kinds.isEmpty())message+=" · masked bytes by kind, original / your object: "+kinds.join(", ");
    const auto unneeded=std::ranges::count_if(binding->usefulness,[](const auto& item){return item.second.state==diff::MaskDecisionState::NoLongerNeeded;});
    if(unneeded)message+=QString(" · no longer needed: %1").arg(unneeded);
    if(result.masked) {
        const auto percent=[](const auto& p){return p?text(diff::format_percent(*p))+"%":QString("n/a");};
        message+=" · effective "+percent(result.masked->strict_percent)+" strict / "+percent(result.masked->code_only_percent)+" code-only (initial scores are raw)";
    }
    return message;
}

QString row_coverage(const diff::Result& result)
{
    return result.data_statistics || result.rows_complete() ? QString{} : QString(" · showing %1/%2 rows").arg(result.rows.size()).arg(result.row_count);
}
}
NameReviewMembers name_review_members(const diff::Archive &archive)
{
    NameReviewMembers members(std::in_place);
    for (const auto &entry : archive.members())
        if (entry.kind == diff::ArchiveMemberKind::CoffObject)
            members->emplace_back(entry.identity, entry.name);
    return members;
}
void check_comparison_renames(diff::NameProposalPlan &plan, const ProjectReadView &revision, const PeImage &image,
    const std::filesystem::path &object_path, std::string_view selected_unit, std::string_view member_identity,
    const NameReviewMembers &members,
    bool check_names, std::vector<diff::NameProposal::ObjectStamp> stamps, const NativeTaskControl &control)
{
    const bool renaming = std::ranges::any_of(plan.rows, [](const auto &row) { return row.current && row.selectable; });
    if (!renaming)
    {
        diff::guard_name_proposals(plan, std::move(stamps));
        return;
    }
    std::unordered_map<std::string_view,const ProjectSymbol*> original_names;
    for (const auto &symbol : revision.symbols()) {
        const auto [entry, added] = original_names.emplace(symbol.name, &symbol);
        if (!added) entry->second = nullptr;
    }
    std::error_code inventory_error;
    auto inventory_root=object_path.parent_path();
    const auto& configured=revision.diff_configuration().rebuilt_root();
    if(!configured.empty()) {
        inventory_root=std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(configured.data()),configured.size()));
        if(inventory_root.is_relative())inventory_root=revision.root()/inventory_root;
    }
    const auto identity = [&](const std::string& spelling) {
        return diff::name_review_object_path(inventory_root, revision.root(), spelling);
    };
    const auto open_identity = identity(utf8(QString::fromStdU16String(object_path.generic_u16string())));
    const auto folder_identity = identity(utf8(QString::fromStdU16String(std::filesystem::absolute(inventory_root).generic_u16string())));
    const auto object_label_for = [&](const std::filesystem::path& path) {
        return utf8(QString::fromStdU16String(path.lexically_relative(folder_identity).generic_u16string()));
    };
    std::error_code links_error;
    const bool may_have_aliases = std::filesystem::hard_link_count(object_path, links_error) != 1 || links_error;
    const auto same_file = [&](const auto& path, const auto& resolved) {
        if (resolved == open_identity) return true;
        if (!may_have_aliases) return false;
        std::error_code error;
        return std::filesystem::equivalent(path, object_path, error);
    };
    std::set<std::string> others;
    for(const auto& unit:diff::project_comparison_units(revision,&control))
        if(unit.id!=selected_unit) {
            auto spelling=unit.object_path;
            const auto resolved_settings=resolved_object_settings(revision.diff_configuration(),revision);
            const auto setting=resolved_settings->units.find(unit.id);
            if(setting!=resolved_settings->units.end()&&!setting->second.object_path.empty())spelling=setting->second.object_path;
            if(spelling.empty())continue;
            const auto path=identity(spelling);
            if(path!=open_identity)others.insert(object_label_for(path));
        }
    for(std::filesystem::recursive_directory_iterator it(inventory_root,inventory_error),end;!inventory_error && it!=end;it.increment(inventory_error)) {
        detail::task_checkpoint(&control);
        if(!it->is_regular_file(inventory_error))continue;
        auto extension=it->path().extension().string();std::ranges::transform(extension,extension.begin(),[](unsigned char c){return char(std::tolower(c));});
        if(extension!=".obj" && extension!=".lib" && extension!=".a")continue;
        const auto resolved = identity(utf8(QString::fromStdU16String(it->path().generic_u16string())));
        if (!same_file(it->path(), resolved)) others.insert(object_label_for(resolved));
    }
    if(inventory_error)others.insert("the objects folder (file list unavailable)");
    if (!member_identity.empty())
        others.insert(
            utf8(QString::fromStdU16String(object_path.filename().generic_u16string())) +
            " (other objects in this library)");
    std::vector<diff::ImageStoredObject> kept;
    std::map<std::string,const diff::ImageStoredObject*> evidence;
    bool has_kept_entries=false;
    if(!others.empty()) {
        // An empty store has no evidence to validate. Avoid hashing
        // the complete revision on each edit just to discover that.
        diff::ImageResultStore location(revision.root(),{});
        std::error_code cache_error;
        for(std::filesystem::directory_iterator it(location.directory(),cache_error),end;!cache_error&&it!=end;it.increment(cache_error))
            if(it->path().extension()==".json"&&it->path().filename()!="summary.json"&&it->path().filename()!="objects.json"){has_kept_entries=true;break;}
    }
    if(has_kept_entries) {
    diff::ImageModeOptions evidence_options;evidence_options.rebuilt_root=inventory_root;
    diff::ImageResultStore store(revision.root(),diff::image_store_context(revision,image,evidence_options,{}));
    kept=store.name_review_evidence(inventory_root);
    for(const auto& item:kept)evidence.emplace(object_label_for(identity(item.key.stamp.path)),&item);
    }
    for(const auto& item:kept) {
        const auto evidence_file=inventory_root/native_path(text(item.key.stamp.path));
        const bool same_container = same_file(evidence_file, identity(item.key.stamp.path));
        if(same_container && (member_identity.empty() || item.key.stamp.member==member_identity))continue;
        auto where=item.key.stamp.path;
        if(!item.key.stamp.member.empty()) {
            auto label = std::string("another object in this library");
            if (same_container && members)
                for (const auto &[member, name] : *members)
                    if (member == item.key.stamp.member)
                        label = name;
            where+=" : "+label;
        }
        for(auto& row:plan.rows) {
            if(row.current_name.empty()||!row.selectable||!row.current)continue;
            bool uses_old=false,referenced=false,depends=false,direct_positive=false,all_matched=true;
            for(const auto& name:item.defined_names)
                if(diff::image_store_decode_bytes(name.at("name_hex").get<std::string>())==row.current_name) {
                    referenced |= name.value("referenced",false);
                    uses_old |= name.value("defined",false)||name.value("referenced",false);
                }
            for(const auto& old:item.rows) {
                const auto score=old.find("strict_percent");
                const auto id=old.find("symbol_id");
                const bool matches=id!=old.end()&&id->is_string()&&id->get<std::string>()==*row.current&&old.value("name",std::string{})==row.current_name;
                direct_positive |= matches&&old.value("pairing_rule",std::string{})=="exact"&&score!=old.end()&&score->is_number()&&score->get<double>()>0;
                all_matched &= score!=old.end()&&score->is_number()&&score->get<double>()==100;
                depends |= matches;
            }
            if(const auto ids=item.dependency_proof.find("symbols");ids!=item.dependency_proof.end()&&ids->is_array())
                for(const auto& id:*ids)depends |= id==*row.current;
            const auto unique=original_names.find(row.current_name);
            const bool reference_proof=referenced&&depends&&all_matched&&item.dependency_proof.value("known",false)
                &&unique!=original_names.end()&&unique->second&&unique->second->id==*row.current;
            if(uses_old&&(direct_positive||reference_proof)&&check_names) {
                row.selectable=false;row.ticked=false;row.action=diff::NameProposal::Action::Conflict;
                row.conflict="Renaming "+row.current_name+" to "+row.proposed+" would stop a name matching in "+where+". Rebuild "+where+" with "+row.proposed+", then compare it at Project.";
            } else if(uses_old && check_names) {
                row.ticked=false;
                row.conflict="For "+row.current_name+", the cached result for "+where+" cannot tell whether this name can change. Compare it at Project, or tick this name to apply it.";
            }
        }
    }
    if (members && !member_identity.empty()) {
        const auto sentinel =
            utf8(QString::fromStdU16String(object_path.filename().generic_u16string())) +
            " (other objects in this library)";
        bool complete=true;
        for (const auto &[member, name] : *members) {
            (void)name;
            if (member != member_identity)
                complete &= std::ranges::any_of(kept, [&](const auto &item) {
                    return item.key.stamp.member == member && identity(item.key.stamp.path) == open_identity;
                });
        }
        if(complete)others.erase(sentinel);
    }
    std::vector<diff::NameProposal::ObjectStamp> guarded = std::move(stamps);
    std::vector<std::string> missing;
    for(const auto& other:others) {
        const auto found=evidence.find(other);
        const auto* item=found==evidence.end()?nullptr:found->second;
        const auto other_path=std::filesystem::absolute(inventory_root/native_path(text(other)));
        const auto other_stamp=diff::image_object_stamp(other_path,other);
        if(other_stamp.valid)guarded.push_back({utf8(QString::fromStdU16String(other_path.generic_u16string())),std::to_string(other_stamp.size),std::to_string(other_stamp.write_time)});
        if(!item)missing.push_back(other);
    }
    if(!missing.empty())for(auto& row:plan.rows) {
        if(row.current_name.empty() || !row.selectable)continue;
        row.ticked=false;
        row.conflict=diff::name_review_missing_note(row.current_name,missing);
    }
    const auto root_text=inventory_root.u8string();
    diff::guard_name_proposals(plan,std::move(guarded),std::string(reinterpret_cast<const char*>(root_text.data()),root_text.size()));
}
namespace {
void plan_comparison_names(const std::shared_ptr<DiffTargetCapture>& input,
    const std::shared_ptr<const diff::Object>& base, const std::filesystem::path& object_path,
    const std::optional<QByteArray>& captured_stamp, const diff::CompareOptions& compare_options,
    const std::shared_ptr<std::shared_ptr<const diff::Result>>& result,
    const std::shared_ptr<std::shared_ptr<const diff::SymbolInput>>& base_input,
    const std::shared_ptr<std::shared_ptr<const diff::NameProposalPlan>>& names,
    const std::shared_ptr<std::string>& name_reason, const std::shared_ptr<const diff::Archive>& archive,
    std::optional<std::size_t> member, const NativeTaskControl& control, std::string_view captured_member = {})
{
    const auto member_identity = archive && member ? archive->members()[*member].identity : std::string(captured_member);
            if(input->image && *base_input && *result) {
                auto proposed=diff::name_proposals(*input->input,**base_input,**result,*input->image,compare_options,name_reason.get());
                if(!name_reason->empty())*name_reason=utf8(QString::fromStdU16String(object_path.filename().generic_u16string()))+": "+*name_reason;
                if(!proposed.empty()) {
                    std::error_code error;const auto file=std::filesystem::absolute(object_path);
                    const auto size=std::filesystem::file_size(file,error);const auto time=std::filesystem::last_write_time(file,error);
                    const std::array selected{object_path};const bool same=!error && captured_stamp && input_stamp(selected,{},&control)==captured_stamp;
                    const diff::NameProposal::ObjectStamp stamp{utf8(QString::fromStdU16String(file.generic_u16string())),std::to_string(size),std::to_string(time.time_since_epoch().count())};
                    for(auto& proposal:proposed) {
                        proposal.objects.push_back(stamp);
                        if(!same){proposal.selectable=false;proposal.ticked=false;proposal.action=diff::NameProposal::Action::Conflict;proposal.conflict=proposal.proposed+" in "+utf8(QString::fromStdU16String(object_path.generic_u16string()))+" changed or moved. Compare that object at its current path before applying names.";}
                    }
                    const std::array groups{std::move(proposed)};
                    auto plan=diff::plan_name_proposals(input->revision,*input->image,diff::merge_name_proposals(groups),diff::NameMappingGuard::SessionGeneration);
                    std::vector<diff::NameComparisonRange> compared;
                    std::unordered_map<std::string_view,const ProjectSymbol*> original_names;
                    for(const auto& symbol:input->revision.symbols()) {
                        const auto [found,added]=original_names.emplace(symbol.name,&symbol);
                        if(!added)found->second=nullptr;
                    }
                    const auto object=diff::object_for(*base,input->revision.toolchain(),&control);
                    for(std::size_t i=0;i<base->symbols().size();++i) {
                        const auto& symbol=base->symbols()[i];
                        if(symbol.location!=diff::Location::Defined || !symbol.section || symbol.section_symbol || symbol.marker())continue;
                        const auto original=original_names.find(symbol.name);
                        if(original==original_names.end() || !original->second || !original->second->rva)continue;
                        const auto rebuilt=diff::read_rebuilt_symbol(object,i,&control);
                        compared.push_back({original->second->extent_start().value,rebuilt.size-rebuilt.lead+original->second->lead,symbol.name});
                    }
                    diff::protect_name_proposals(plan,compared);
                    std::unordered_set<std::string> used;
                    for(const auto& symbol:base->symbols())if(symbol.section && symbol.location==diff::Location::Defined)used.insert(symbol.name);
                    for(const auto& section:base->sections())for(const auto& field:section.relocations)
                        if(field.target<base->symbols().size())used.insert(base->symbols()[field.target].name);
                    for(auto& row:plan.rows)if(!row.current_name.empty() && used.contains(row.current_name)) {
                        row.selectable=false;row.ticked=false;row.action=diff::NameProposal::Action::Conflict;
                        const auto object_name=utf8(QString::fromStdU16String(object_path.filename().generic_u16string()));
                        row.conflict=row.current_name+" is still used in "+object_name+". Rebuild "+object_name+" with "+row.proposed+", then compare it at Project.";
                    }
                    check_comparison_renames(plan, input->revision, *input->image, object_path,
                        ProjectScores::unit(input->revision,*input->input), member_identity,
                        archive && member ? name_review_members(*archive) : std::nullopt,
                        compare_options.criteria.name, {stamp}, control);
                    *names=std::make_shared<const diff::NameProposalPlan>(std::move(plan));
                }
            }
}
}
SymbolPage::SymbolPage(std::shared_ptr<ProjectContext> context, std::function<void(Rva)> navigate, QMainWindow& host,
                       std::function<void(Rva)> follow_mapper_cursor)
    : QWidget(&host), host_(host), context_(std::move(context)), session_(context_->session()), navigate_(std::move(navigate)),
      follow_mapper_cursor_(follow_mapper_cursor ? std::move(follow_mapper_cursor) : navigate_),
      runner_(std::make_unique<LatestTaskRunner>("mapping-diff-worker")),
      base_runner_(std::make_unique<LatestTaskRunner>("diff-object-reader")),
      package_runner_(std::make_unique<LatestTaskRunner>("diff-package-reader")),
      catalog_runner_(std::make_unique<LatestTaskRunner>("diff-package-catalog")),
      object_score_runner_(std::make_unique<LatestTaskRunner>("diff-object-scores", QThread::LowPriority)), root_(session_.info().root)
{
    build_active_ = output_reads().building();
    chrome_=std::make_unique<CompareActionList>(host_,*this);auto& chrome=*chrome_;
    chrome.activated=[this] { view_->set_focus_anchors(*sidebar_tabs_,*filter_,*symbols_);actions(); };
    auto* central = this;
    auto* central_layout = new QVBoxLayout(central); central_layout->setContentsMargins(ui::flush_margins);
    const QPointer<SymbolPage> self(this);
    view_ = new FunctionDiffView({
        [self] { return self && self->current(); }, [self] { return !self || self->reads_suspended_; },
        [self] {
            if (!self) return;
            // Edit > Copy bytes and Copy address follow the selected row.
            if (self->copy_bytes_) {
                self->copy_bytes_->setEnabled(self->result_ && self->view_->can_copy_row());
                self->copy_address_->setEnabled(self->copy_bytes_->isEnabled());
            }
            self->show_row();
            if (self->follow_rows_->isChecked()) self->follow_row();
        },
        [self](const QPoint& at) { if (self) self->show_row_menu(at); },
        [self](const QString& message, int duration) { if (self) self->statusBar()->showMessage(message, duration); },
        [self] { if (self) self->refresh_data_scope(); },
        [self](const QString& note, bool row_ready) { if (self) { self->view_note_ = note; if (row_ready) self->show_row(); else self->actions(); } },
        [self] { if (self) self->details_action_->setChecked(true); },
        [self] { if (self) self->options_->present(); },
        [self](bool forward) { if (self) self->step_symbol(forward, true); },
        [self] { if (self) self->apply_names(true); },
        [self] { return self ? self->request_ : UINT64_MAX; },
        [self] { if(self)self->source_changed(); },
        [self] { if(self&&!output_reads().read_despite_outside_compile())self->reload_inputs(true); },
        [self] { if(self&&self->build_now_)self->build_now_->trigger(); },
        [self](Rva address) { if (self && self->navigate_) self->navigate_(address); }

    }, central);
    output_reads().register_reader(this, [this] {
        return !output_reader_draining_ && !base_runner_->active() && !package_runner_->active() &&
               !catalog_runner_->active() && !runner_->active() && !view_->busy() && !object_score_runner_->active();
    });
    auto* content = view_;
    options_ = new OptionsWindow("Comparison options", "diffOptions", this);
    auto *settings_button = new QPushButton("Settings\u2026", options_);
    settings_button->setObjectName("diffOpenSettings");
    options_->section("Settings")->addWidget(settings_button);
    connect(settings_button, &QPushButton::clicked, this, [this] { open_settings(session_, &host_); });
    auto* input_options = options_->section("Your object");

    auto* file_row = new QHBoxLayout;
    auto* choose = new QPushButton("Your object…", central); choose->setObjectName("chooseDiffObject");
    file_ = new QLineEdit(central); file_->setObjectName("diffObjectPath"); file_->setReadOnly(true);
    auto* library=new QPushButton("Library…",central);library->setObjectName("chooseDiffArchive");

    copy_unified_ = new QAction("Copy as unified diff", this); copy_unified_->setObjectName("diffCopyUnified");
    copy_unified_->setToolTip("Copies the displayed rows as a unified diff, for issues and chat.");
    copy_unified_->setShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_C));
    copy_unified_->setEnabled(false);
    connect(copy_unified_, &QAction::triggered, this, &SymbolPage::copy_unified_diff);
    file_row->addWidget(library);
    file_row->addWidget(choose); file_row->addWidget(file_, 1);
    input_options->addLayout(file_row);
    connect(choose, &QPushButton::clicked, this, [this] {
        QPointer<SymbolPage> self(this);
        QSettings settings;
        const auto path = QFileDialog::getOpenFileName(this, "Choose your object (i386 COFF)", settings.value("diff/lastObject").toString(), "COFF objects (*.obj);;All files (*)");
        if (self && !path.isEmpty()) { settings.setValue("diff/lastObject", path); self->open_base(path); }
    });
    connect(library,&QPushButton::clicked,this,[this]{
        QPointer<SymbolPage> self(this);QSettings settings;
        const auto path=QFileDialog::getOpenFileName(this,"Choose library",settings.value("diff/lastArchive").toString(),"Libraries (*.lib *.a);;All files (*)");
        if(self&&!path.isEmpty()){settings.setValue("diff/lastArchive",path);self->open_archive(path);}
    });
    member_controls_=new QWidget(central);auto* members=new QHBoxLayout(member_controls_);members->setContentsMargins(ui::flush_margins);
    member_button_ = new QPushButton("Object in a library…", member_controls_);
    member_button_->setObjectName("chooseDiffArchiveMember");
    member_label_=new QLabel(member_controls_);member_label_->setObjectName("diffArchiveMember");member_label_->setTextFormat(Qt::PlainText);member_label_->setTextInteractionFlags(Qt::TextSelectableByMouse);member_label_->setMinimumWidth(0);member_label_->setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred);
    members->addWidget(member_button_);members->addWidget(member_label_,1);input_options->addWidget(member_controls_);member_controls_->hide();
    connect(member_button_,&QPushButton::clicked,this,&SymbolPage::choose_archive_member);

    pdb_choose_=new QPushButton("Type PDB…",central);pdb_choose_->setObjectName("chooseDiffTypePdb");
    pdb_choose_->setToolTip("Choose the matching VC5 or VC6 PDB (version 2.00) for its types. This picker does not open paths stored in the object.");
    pdb_controls_=new QWidget(central);auto* pdb_row=new QHBoxLayout(pdb_controls_);pdb_row->setContentsMargins(ui::flush_margins);
    pdb_label_=new QLabel(pdb_controls_);pdb_label_->setObjectName("diffTypePdb");pdb_label_->setTextFormat(Qt::PlainText);
    pdb_label_->setTextInteractionFlags(Qt::TextSelectableByMouse);pdb_label_->setMinimumWidth(0);
    pdb_label_->setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred);
    pdb_clear_=new QPushButton("Clear PDB",pdb_controls_);pdb_clear_->setObjectName("clearDiffTypePdb");
    pdb_default_ = new QPushButton("Use the object's PDB setting", pdb_controls_);
    pdb_default_->setObjectName("useDiffUnitTypePdb");
    pdb_default_->setToolTip("Use the PDB in the project's settings for this object. Clear PDB compares "
                             "without a PDB in this window.");
    pdb_find_ = new QPushButton("Find PDB", pdb_controls_);
    pdb_find_->setObjectName("findDiffTypePdb");
    pdb_find_->setToolTip("Use the PDB path recorded in your /Zi object, or look for the same file name next to "
                          "the object. It is used only when its signature and age match.");
    pdb_row->addWidget(pdb_choose_);
    pdb_row->addWidget(pdb_find_);
    pdb_row->addWidget(pdb_label_, 1);
    pdb_row->addWidget(pdb_clear_);
    pdb_row->addWidget(pdb_default_);
    input_options->addWidget(pdb_controls_);
    auto* types_button = new QAction("Build types…", this);
    types_button->setObjectName("diffBuildTypes");
    types_button->setToolTip("Compile one compile record again with /Z7 in a private directory and show its type for "
                             "the symbol of your object as a hint. The command is shown for review before anything runs.");
    types_button->setEnabled(!root_.isEmpty());
    connect(types_button, &QAction::triggered, this, &SymbolPage::build_types);
    type_hint_ = new QLabel(central);
    type_hint_->setObjectName("diffTypeHint");
    type_hint_->setTextFormat(Qt::PlainText);
    type_hint_->setWordWrap(true);
    type_hint_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    type_hint_->setContentsMargins(ui::bar_margins);
    type_hint_->hide();
    connect(pdb_default_, &QPushButton::clicked, this, &SymbolPage::use_unit_type_pdb);
    connect(pdb_choose_,&QPushButton::clicked,this,[this]{
        QPointer<SymbolPage> self(this);QSettings settings;
        const auto path=QFileDialog::getOpenFileName(this,"Choose matching PDB type server",
            settings.value("diff/lastTypePdb").toString(),"PDB type servers (*.pdb);;All files (*)");
        if(self&&!path.isEmpty()){settings.setValue("diff/lastTypePdb",path);self->open_type_pdb(path);}
    });
    connect(pdb_clear_,&QPushButton::clicked,this,[this]{open_type_pdb({});});
    connect(pdb_find_, &QPushButton::clicked, this, &SymbolPage::find_type_pdb);

    auto* build_dock = new QDockWidget("Build", this); build_dock->setObjectName("diffBuildDock");
    build_panel_ = new BuildPanel(root_, [this] {
        return !base_runner_->active() && !package_runner_->active() && !catalog_runner_->active() && !runner_->active();
    }, build_dock);
    build_dock->setWidget(build_panel_); chrome.dock(Qt::BottomDockWidgetArea, build_dock); build_dock->hide();
    connect(&output_reads(), &OutputReadCoordinator::buildActivityChanged, this, &SymbolPage::build_active_changed);
    connect(build_panel_, &BuildPanel::projectConfigurationChanged, this, [this](DiffConfiguration config, std::uint64_t generation) {
        session_.update_diff_configuration(std::move(config), generation);
    });
    build_panel_->set_object_list([self = QPointer<SymbolPage>(this)] {
        std::vector<BuildSetupObject> objects;
        if (!self || !self->unit_scores_) return objects;
        const auto& info = self->session_.info();
        for (const auto& unit : *self->unit_scores_) {
            if (!unit.origin.empty()) continue;
            build::SharedBuildUnit object{unit.id, unit.object_path, {}, unit.name};
            if (info.object_settings) {
                object.settings_resolved = true;
                if (const auto entry = info.object_settings->units.find(unit.id); entry != info.object_settings->units.end()) object.settings = entry->second;
                if (const auto key = info.object_settings->keys.find(unit.id); key != info.object_settings->keys.end()) object.settings_key = key->second;
            }
            auto label = text(build::build_object_label(object, info.diff_configuration));
            objects.push_back({std::move(object), std::move(label)});
        }
        std::ranges::sort(objects, [](const auto& a, const auto& b) { return QString::compare(a.label, b.label, Qt::CaseInsensitive) < 0; });
        return objects;
    });
    update_build_context();
    view_->set_io_enabled(!output_reads().gui_building(),!root_.isEmpty());
    connect(&output_reads(),&OutputReadCoordinator::buildActivityChanged,this,[this]{view_->set_io_enabled(!output_reads().gui_building(),!root_.isEmpty());});
    for (QPushButton* button : {choose, library}) {
        button->setDisabled(output_reads().gui_building());
        // Waiting on another program's compile, F5 still reads, so it stays available.
        connect(&output_reads(), &OutputReadCoordinator::buildActivityChanged, button, [button] { button->setDisabled(output_reads().gui_building()); });
    }
    const auto show_build_panel = [build_dock] {
        // A floating panel leaves the table its full height.
        if (build_dock->isHidden()) { build_dock->setFloating(true); build_dock->resize(860, 560); }
        build_dock->show(); build_dock->raise();
    };
    connect(build_panel_, &BuildPanel::showRequested, this, show_build_panel);

    package_controls_ = new QWidget(central);
    auto* package_row = new QHBoxLayout(package_controls_); package_row->setContentsMargins(ui::flush_margins);
    auto* choose_package = new QPushButton("Open export package…", package_controls_);
    choose_package->setObjectName("chooseDiffPackage");
    package_file_ = new QLineEdit(package_controls_); package_file_->setObjectName("diffPackagePath"); package_file_->setReadOnly(true);
    package_unit_ = new QComboBox(package_controls_); package_unit_->setObjectName("diffPackageUnit"); package_unit_->setEditable(true);
    package_unit_->setInsertPolicy(QComboBox::NoInsert); package_unit_->setMinimumContentsLength(18);
    package_unit_->setToolTip("Object ID. The first 256 objects are listed. Enter another ID to choose it.");
    package_row->addWidget(choose_package); package_row->addWidget(package_file_, 1);
    package_row->addWidget(new QLabel("Object", package_controls_)); package_row->addWidget(package_unit_);
    package_row->setContentsMargins(ui::bar_margins); package_controls_->hide();
    connect(choose_package, &QPushButton::clicked, this, [this] {
        QPointer<SymbolPage> self(this);
        QSettings settings;
        const auto path = QFileDialog::getExistingDirectory(this, "Choose an export package", settings.value("diff/lastPackage").toString());
        if (self && !path.isEmpty()) { settings.setValue("diff/lastPackage", path); self->open_package(path); }
    });
    connect(package_unit_, &QComboBox::currentTextChanged, this, [this] {
        weak_unit_id_.clear();weak_unit_query_.clear();weak_unit_source_=-1;
        if (!package_source() || package_loading_) return;
        ++request_; runner_->cancel(); view_->cancel(); selector_.clear(); selector_is_id_ = false; base_symbol_.reset(); target_->clear();
        set_working_status("Choosing the object in the export package…");
        fill_package_symbols(); actions();
    });
    auto* selection = new QHBoxLayout;
    auto* target_options = options_->section("Paired with");
    target_options->addLayout(selection);
    selection->addWidget(new QLabel("Symbol", central));
    target_ = new QLineEdit(central); target_->setObjectName("diffTargetSelector"); selection->addWidget(target_, 1);
    target_->setToolTip("A symbol ID, an emission ID or a raw linkage name. Press Enter to compare it.");
    mapping_unit_controls_ = new QWidget(central);
    auto* unit_row = new QHBoxLayout(mapping_unit_controls_); unit_row->setContentsMargins(ui::flush_margins);
    unit_row->addWidget(new QLabel("Object", mapping_unit_controls_));
    unit_filter_ = new QLineEdit(mapping_unit_controls_); unit_filter_->setObjectName("diffComparisonUnit");
    unit_filter_->setPlaceholderText("Automatic"); unit_filter_->setMaximumWidth(ui::short_field_width);
    unit_filter_->setToolTip("Enter an object ID or unique name and press Enter. A module with several objects needs this to choose a definition. Clear the field to choose automatically.");
    unit_row->addWidget(unit_filter_); selection->addWidget(mapping_unit_controls_);
    unit_weak_button_=new QAction("Weak declarations in this object…",this);
    unit_weak_button_->setObjectName("diffUnitWeak");
    unit_weak_button_->setToolTip("Compare all weak resolver declarations in this object, including unused records. No function selection is required.");
    connect(unit_weak_button_,&QAction::triggered,this,&SymbolPage::show_unit_weak);
    weak_decisions_button_=new QAction("Stored weak decisions…",this);
    weak_decisions_button_->setObjectName("diffWeakDecisions");
    weak_decisions_button_->setToolTip("Review removal of stored declarations or projections in the applied draft. No function or object of yours is required.");
    weak_declaration_button_=new QAction("Review weak declaration…",this);
    weak_declaration_button_->setObjectName("diffWeakDeclaration");
    weak_declaration_button_->setToolTip("Create or update one weak declaration read from your object in the working mapping. No function or relocation selection is needed.");
    connect(weak_declaration_button_,&QAction::triggered,this,[this]{review_weak_declaration();});
    connect(weak_decisions_button_,&QAction::triggered,this,&SymbolPage::show_weak_decisions);
    connect(unit_filter_,&QLineEdit::textChanged,this,[this] {
        weak_unit_id_.clear();weak_unit_query_.clear();weak_unit_source_=-1;
        weak_decision_unit_id_.clear();weak_decision_query_.clear();
        if(weak_removal_dialog_)weak_removal_dialog_->invalidate("The selected object changed. Close this review and choose the inputs again.");
        if(unit_weak_dialog_){weak_unit_stamp_.clear();unit_weak_dialog_->invalidate("The selected object changed. Press Refresh to read it.");}
    });
    connect(unit_filter_, &QLineEdit::returnPressed, this, [this] {
        weak_decision_unit_id_.clear();weak_decision_query_.clear();
        comparison_unit_ = utf8(unit_filter_->text()); unit_is_id_ = false; base_symbol_.reset();
        ++request_; runner_->cancel(); view_->cancel(); refresh();
    });
    follow_ = new QAction("Follow mapper", this); follow_->setCheckable(true); follow_->setChecked(true);
    follow_->setObjectName("diffFollowMapper");
    follow_->setToolTip("Double-clicking a mapped symbol in the mapper selects it here.");
    follow_rows_ = new QAction("Follow rows", this); follow_rows_->setCheckable(true); follow_rows_->setChecked(true);
    follow_rows_->setObjectName("diffFollowRows");
    follow_rows_->setToolTip("Selecting a row shows its original address in the mapper, without taking focus from this window.");
    connect(target_, &QLineEdit::returnPressed, this, [this] {
        project_row_.reset();
        selector_ = utf8(target_->text()); selector_is_id_ = false; module_.clear();
        update_add_to_module();
        ++request_; runner_->cancel(); view_->cancel();
        if (selector_.empty()) { set_status("Enter the original symbol's ID or linkage name.", true); actions(); }
        else refresh();
    });
    auto* compare_options = options_->section("Compare");
    CriteriaNames criteria_names;
    criteria_names.name = "diffCompareName"; criteria_names.relax_externals = "diffRelaxExternals";
    const auto criteria = add_criteria(*compare_options, options_, criteria_names);
    names_ = criteria.name; addresses_ = criteria.mapped_address; values_ = criteria.data_value; addends_ = criteria.addend;
    storage_ = criteria.storage; types_ = criteria.type; externs_ = criteria.relax_externals;
    for (auto* box : {names_, addends_, storage_, types_, externs_}) box->setChecked(true);
    for (auto* box : {names_, addresses_, values_, addends_, storage_, types_, externs_})
        connect(box, &QCheckBox::toggled, this, [this] { refresh(); });
    values_->setEnabled(false);
    ignore_masks_=new QCheckBox("Ignore masks",central);ignore_masks_->setObjectName("diffIgnoreMasks");
    ignore_masks_->setToolTip("Compare raw bytes in this window without changing saved masks. Uncheck to use the saved policy. Package comparisons do not inherit project masks.");
    connect(ignore_masks_,&QCheckBox::toggled,this,[this]{refresh();});
    auto* padding_controls=new QHBoxLayout;
    padding_policy_=add_padding_choice(*padding_controls,central,"diffPaddingPolicy");
    padding_policy_->setItemData(0,static_cast<int>(diff::PaddingPolicy::Ignore));
    padding_policy_->setItemData(1,static_cast<int>(diff::PaddingPolicy::Report));
    padding_policy_->setItemData(2,static_cast<int>(diff::PaddingPolicy::Objdiff));
    show_padding_=new QCheckBox("Show padding",central);show_padding_->setObjectName("diffShowPadding");
    show_padding_->setToolTip("Shows physical padding rows. Changes no score, mapping or saved preference.");
    padding_controls->addWidget(show_padding_);padding_controls->addStretch();compare_options->addLayout(padding_controls);
    compare_options->addWidget(ignore_masks_);
    connect(padding_policy_,&QComboBox::currentIndexChanged,this,[this]{refresh();});
    connect(show_padding_,&QCheckBox::toggled,this,[this]{install_comparison_rows();update_comparison_status();update_data_view();show_row();});
    preferences_ = new QPushButton("Set as project default", central); preferences_->setObjectName("diffRememberPreferences");
    preferences_->setToolTip("Makes these criteria and padding the project's default. File > Save saves it. Undo reverses it.");
    pair_ = new QPushButton("Pair these two symbols", central); pair_->setObjectName("diffRememberPair");
    pair_->setToolTip("Stores this original symbol and the symbol of your object as a pair. A pair saved in the mapping takes precedence when Symbol follows the mapper. Undo can reverse it, and File > Save writes it.");
    auto* project_row = new QHBoxLayout;
    project_row->addWidget(preferences_); project_row->addWidget(pair_);
    masks_=new QPushButton("Masks…",central);masks_->setObjectName("diffManageMasks");project_row->addWidget(masks_);
    masks_->setToolTip("Reviews the ranges excluded from effective scores. Masks affect reporting only.");
    project_row->addStretch(); options_->section("Project")->addLayout(project_row);
    connect(masks_,&QPushButton::clicked,this,&SymbolPage::manage_masks);
    connect(preferences_, &QPushButton::clicked, this, &SymbolPage::remember_preferences);
    connect(pair_, &QPushButton::clicked, this, &SymbolPage::remember_pair);
    status_ = new QLabel("Choose the object built from this code. Its symbols then fill the list, and choosing one compares it.", central);
    status_->setObjectName("diffStatus"); status_->setTextFormat(Qt::PlainText); status_->setWordWrap(true);
    status_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    banner_ = new SetupBanner("diffBanner", content);
    auto banner_button = [&](const QString &name, const char *object, QAbstractButton *target) {
        QPushButton *forward =
            QByteArrayView(object) == "diffBannerMember"
                ? new BannerCaptionButton(name, QStringLiteral("Object in a library\u2026"), banner_)
                : new QPushButton(name, banner_);
        forward->setObjectName(object);
        connect(forward, &QPushButton::clicked, target, [target] { target->click(); });
        banner_->add_button(forward);
        return forward;
    };
    banner_object_ = banner_button("Your object…", "diffBannerObject", choose);
    banner_library_ = banner_button("Library…", "diffBannerLibrary", library);
    banner_member_ = banner_button("Object in a library…", "diffBannerMember", member_button_);
    banner_unit_ = new QPushButton("Options…", banner_); banner_unit_->setObjectName("diffBannerOptions");
    connect(banner_unit_, &QPushButton::clicked, options_, &OptionsWindow::present);
    banner_->add_button(banner_unit_);
    banner_elsewhere_ = new QPushButton(banner_); banner_elsewhere_->setObjectName("diffBannerElsewhere");
    banner_elsewhere_->setToolTip("Opens the function in the object that has it now.");
    connect(banner_elsewhere_, &QPushButton::clicked, this, [this] { if (const auto open = open_elsewhere_) open(); });
    banner_->add_button(banner_elsewhere_);
    banner_elsewhere_->hide();
    auto *settings_fix = new QPushButton("Settings…", banner_);
    banner_settings_ = settings_fix;
    settings_fix->setObjectName("diffBannerSettings");
    banner_->add_button(settings_fix);
    settings_fix->hide();
    connect(settings_fix, &QPushButton::clicked, this, [this] { open_settings(session_, &host_); });

    statistics_ = new QLabel(central); statistics_->setObjectName("diffDataStatistics");
    statistics_->setTextFormat(Qt::PlainText); statistics_->setWordWrap(true);
    statistics_->setTextInteractionFlags(Qt::TextSelectableByMouse); statistics_->hide();
    record_scope_status_ = new QLabel(central); record_scope_status_->setObjectName("diffRecordScopeStatus");
    record_scope_status_->setTextFormat(Qt::PlainText); record_scope_status_->setWordWrap(true);
    record_scope_status_->setTextInteractionFlags(Qt::TextSelectableByMouse); record_scope_status_->hide();
    view_status_ = view_->data_details();
    auto* split = new QSplitter(Qt::Horizontal, central);
    auto* sidebar = new QWidget(split); auto* sidebar_layout = new QVBoxLayout(sidebar);
    sidebar->setObjectName("diffSidebar"); sidebar_layout->setContentsMargins(ui::sidebar_margins); sidebar_layout->setSpacing(ui::spacing_compact);
    package_filter_ = new QLineEdit(sidebar); package_filter_->setObjectName("diffPackageFilter");
    package_filter_->setPlaceholderText("Filter package targets (case-sensitive)"); package_filter_->hide();
    package_symbols_ = new QListWidget(sidebar); package_symbols_->setObjectName("diffPackageSymbols"); package_symbols_->hide();
    package_matches_ = new QLabel(sidebar); package_matches_->setObjectName("diffPackageMatches"); package_matches_->setWordWrap(true);
    package_matches_->setTextFormat(Qt::PlainText); ui::set_text_tone(*package_matches_, ui::TextTone::Muted); package_matches_->hide();
    sidebar_layout->addWidget(package_filter_); sidebar_layout->addWidget(package_symbols_); sidebar_layout->addWidget(package_matches_);
    connect(package_filter_, &QLineEdit::textChanged, this, &SymbolPage::fill_package_symbols);
    connect(package_symbols_, &QListWidget::currentRowChanged, this, [this](int row) {
        if (!package_source() || row < 0) return;
        selector_ = utf8(package_symbols_->item(row)->data(Qt::UserRole).toString());
        selector_is_id_ = true; target_->setText(text(selector_)); base_symbol_.reset(); refresh();
    });
    sidebar_tabs_ = new QTabBar(sidebar); sidebar_tabs_->setObjectName("diffSidebarTabs"); sidebar_tabs_->setDrawBase(false); sidebar_tabs_->setExpanding(false);
    sidebar_tabs_->addTab("Symbols"); sidebar_tabs_->addTab("Objects");
    sidebar_tabs_->setTabToolTip(1, "Every object and its score from the last Refresh match scores, in folders. Choosing one opens it.");
    sidebar_layout->addWidget(sidebar_tabs_);
    scores_activity_ = new QLabel(sidebar); scores_activity_->setObjectName("diffScoresActivity"); scores_activity_->setTextFormat(Qt::PlainText);
    scores_activity_->setWordWrap(true); scores_activity_->setContentsMargins(ui::cell_margins); scores_activity_->hide();
    sidebar_layout->addWidget(scores_activity_);
    filter_ = new QLineEdit(sidebar); filter_->setPlaceholderText("Filter symbols"); filter_->setObjectName("diffSymbolFilter");
    filter_->setToolTip("Shows symbols of your object whose linkage or readable name contains this text (Ctrl+F).");
    sidebar_layout->addWidget(filter_);
    symbols_ = new QListWidget(sidebar); symbols_->setObjectName("diffSymbols"); sidebar_layout->addWidget(symbols_);
    symbol_delegate_ = new SymbolListDelegate(symbols_); symbols_->setItemDelegate(symbol_delegate_); symbols_->setUniformItemSizes(true);
    symbols_->setFrameShape(QFrame::NoFrame); symbols_->setTextElideMode(Qt::ElideRight);
    units_panel_ = new QWidget(sidebar); units_panel_->setObjectName("diffUnitsPanel");
    auto* units_layout = new QVBoxLayout(units_panel_); units_layout->setContentsMargins(ui::flush_margins); units_layout->setSpacing(ui::spacing_compact);
    auto* order_row = new QHBoxLayout; order_row->setContentsMargins(ui::cell_margins); order_row->setSpacing(ui::spacing_row);
    auto* order_label = new QLabel("Order", units_panel_); order_label->setForegroundRole(QPalette::PlaceholderText);
    unit_order_ = new QComboBox(units_panel_); unit_order_->setObjectName("diffUnitOrder");
    unit_order_->addItem("Binary", "binary"); unit_order_->addItem("Match", "match"); unit_order_->addItem("Name", "name");
    unit_order_->setItemData(0, "The order the objects start in the original executable, which is the order they were linked in.", Qt::ToolTipRole);
    unit_order_->setItemData(1, "Lowest match first, so the next object to work on is on top. Objects with no score go last.", Qt::ToolTipRole);
    unit_order_->setItemData(2, "Alphabetical.", Qt::ToolTipRole);
    unit_order_->setCurrentIndex(std::max(0, unit_order_->findData(QSettings().value("diff/unitOrder", "binary"))));
    order_row->addWidget(order_label); order_row->addWidget(unit_order_, 1);
    units_layout->addLayout(order_row);
    units_list_ = new QListWidget(units_panel_); units_list_->setObjectName("diffUnits"); units_layout->addWidget(units_list_, 1);
    auto* unit_delegate = new SymbolListDelegate(units_list_); unit_delegate->set_show_scores(true); units_list_->setItemDelegate(unit_delegate);
    units_list_->setUniformItemSizes(true); units_list_->setFrameShape(QFrame::NoFrame); units_list_->setTextElideMode(Qt::ElideRight);
    set_empty_text(*units_list_, "No object compared yet. Choose the objects folder, or press Compare everything.");
    units_compare_ = new QPushButton("Compare everything", units_panel_); units_compare_->setObjectName("diffUnitsCompare");
    units_compare_->setToolTip("Compares the object of every module with the objects folder and lists their scores here. It only runs when you ask.");
    units_compare_->hide();
    connect(units_compare_, &QPushButton::clicked, this, [this] { if (refresh_scores_) refresh_scores_->trigger(); });
    units_layout->addWidget(units_compare_);
    sidebar_layout->addWidget(units_panel_); units_panel_->hide();
    connect(unit_order_, &QComboBox::currentIndexChanged, this, [this] {
        QSettings().setValue("diff/unitOrder", unit_order_->currentData());
        fill_units();
    });
    connect(sidebar_tabs_, &QTabBar::currentChanged, this, [this](int tab) {
        symbols_->setVisible(tab == 0); units_panel_->setVisible(tab == 1);
        filter_->setPlaceholderText(tab == 0 ? "Filter symbols" : "Filter objects");
        filter_->setToolTip(tab == 0 ? "Shows symbols of your object whose linkage or readable name contains this text (Ctrl+F)." : "Shows objects whose name contains this text (Ctrl+F).");
        filter_->clear();
    });
    connect(units_list_, &QListWidget::itemClicked, this, [this](QListWidgetItem* item) {
        if (item->data(SymbolListDelegate::section_role).toBool()) {
            const auto folder = item->data(Qt::UserRole + 4).toString();
            if (!collapsed_unit_folders_.remove(folder)) collapsed_unit_folders_.insert(folder);
            fill_units();
        } else open_unit(item->data(Qt::UserRole).toString());
    });
    mark_unit_done_=chrome.action(new QAction("Mark object done",this));mark_unit_done_->setObjectName("diffUnitComplete");
    mark_unit_done_->setCheckable(true);mark_unit_done_->setEnabled(false);
    mark_unit_done_->setToolTip("Records in the project's diff settings that nothing is left to do in this object. Reports include it. Scores are unchanged.");
    connect(mark_unit_done_,&QAction::toggled,this,[this](bool on) {
        const auto unit=utf8(mark_unit_done_->data().toString());
        const auto generation=session_.info().generation;QPointer<SymbolPage> self(this);
        session_.read_build_unit(unit,[self,generation,on](BuildUnitCapture capture) {
            if(!self || !capture.unit || self->session_.info().generation!=generation)return;
            try {
                auto config=self->session_.info().diff_configuration;std::string key;
                if(const auto resolved=self->session_.info().object_settings)if(const auto found=resolved->keys.find(capture.unit->id);found!=resolved->keys.end())key=found->second;
                if(key.empty()){key=object_settings_path_key(capture.unit->object_path);config=with_diff_object_entry(config,capture.unit->object_path,DiffSettingsFile::Shared);}
                self->session_.update_diff_configuration(with_diff_unit_complete(config,key,on),generation);
            }catch(const std::exception& error){self->report_problem(text(error.what()));}
        },true);
    });
    apply_names_row_=chrome.action(new QAction("Apply name in the mapping",this));apply_names_row_->setObjectName("diffApplyNamesRow");
    connect(apply_names_row_,&QAction::triggered,this,[this]{apply_names(true);});
    row_separator_=chrome.separator();
    units_list_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(units_list_, &QWidget::customContextMenuRequested, this, [this](QPoint at) {
        auto* item = units_list_->itemAt(at);
        if (!item || item->data(SymbolListDelegate::section_role).toBool()) return;
        const auto unit = utf8(item->data(Qt::UserRole).toString());
        const auto& configuration = session_.info().diff_configuration;
        const auto& settings=session_.info().object_settings?session_.info().object_settings->units:configuration.units();
        const auto setting=settings.find(unit);
        const bool complete=setting!=settings.end() && setting->second.complete;
        auto* mark=mark_unit_done_;
        {const QSignalBlocker blocked(mark);mark->setChecked(complete);}
        mark->setData(text(unit));mark->setEnabled(!session_.busy()&&session_.info().loaded);
        chrome_->popup("diffUnits",{mark},units_list_->viewport()->mapToGlobal(at));
    });
    connect(&session_, &Session::infoChanged, this, [this] { if (complete_units() != shown_complete_units_) fill_units(); });
    connect(filter_, &QLineEdit::textChanged, this, [this] { if (sidebar_tabs_->currentIndex() == 0) fill_symbols(); else fill_units(); });
    connect(symbols_, &QListWidget::currentRowChanged, this, [this](int row) {
        if (filling_ || !base_ || row < 0) return;
        if (const auto original = symbols_->item(row)->data(SymbolListDelegate::original_symbol_role); original.isValid()) {
            base_symbol_.reset();
            selector_ = utf8(original.toString()); selector_is_id_ = true; target_->setText(original.toString());
            refresh();
            return;
        }
        const auto symbol = symbols_->item(row)->data(Qt::UserRole);
        if (!symbol.isValid()) return;
        base_symbol_ = static_cast<std::size_t>(symbol.toULongLong());
        if (project_row_) {
            const auto frame = context_->project_scores()->frame_for_row(*project_row_);
            if (frame) for (const auto& value : frame->symbols) {
                const auto facts = value.toObject();
                if (facts["input"] == project_row_->facts["input"] && facts["member_identity"] == project_row_->facts["member_identity"] &&
                    facts["base_symbol_index"].toInteger(-1) == static_cast<qint64>(*base_symbol_)) {
                    compare_project_row(context_->project_scores()->row(frame,facts)); return;
                }
            }
            remember_pair_after_compare_ = false;
    project_row_.reset();
        }
        if (!package_source()) {
            selector_ = base_->symbols()[*base_symbol_].name; selector_is_id_ = false;
            // A number says nothing: what's mapped there may go by another one. So may what an old name pairs with.
            if (const auto* scores = list_scores(open_unit_id())) {
                const auto name = text(selector_);
                const auto mapped = scores->linked.contains(name) ? scores->linked.value(name) : scores->renamed.value(name).symbol_id;
                if (!mapped.isEmpty()) { selector_ = utf8(mapped); selector_is_id_ = true; }
            }
            target_->setText(text(selector_));
        }
        refresh();
    });
    connect(symbols_, &QListWidget::itemClicked, this, [this](QListWidgetItem* item) {
        if (!item->data(SymbolListDelegate::section_role).toBool()) return;
        const auto section = item->data(Qt::UserRole + 4).toInt();
        if (!collapsed_sections_.remove(section)) collapsed_sections_.insert(section);
        fill_symbols();
    });
    set_empty_text(*symbols_, "Choose your object to list its symbols");
    symbols_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(symbols_, &QWidget::customContextMenuRequested, this, [this](const QPoint& position) {
        if (auto* item = symbols_->itemAt(position); item && item->data(Qt::UserRole).isValid()) symbols_->setCurrentItem(item);
        if (!pair_definition_->isEnabled()) return;
        chrome_->popup("diffSymbols",{pair_definition_},symbols_->viewport()->mapToGlobal(position));
    });
    split->addWidget(sidebar); split->addWidget(content); split->setStretchFactor(1, 1); split->setSizes({250, 1200});
    central_layout->addWidget(split, 1);
    view_->compose(banner_,package_controls_,type_hint_);
    auto button = [&](const QString& name, auto slot) { auto* value = new QAction(name, this); connect(value, &QAction::triggered, this, slot); return value; };
    visit_ = button("Show instruction in mapper", &SymbolPage::visit_row); rename_ = button("Rename original symbol…", &SymbolPage::rename_symbol);
    visit_->setObjectName("diffShowInMapper");
    visit_->setStatusTip("Shows the start of this row in the original executable.");
    visit_operand_ = button("Show target in mapper", &SymbolPage::visit_operand);
    visit_operand_->setObjectName("diffShowOperandInMapper");
    visit_operand_->setVisible(false);
    accept_ = button("Restore relocation", &SymbolPage::accept_reference); rebind_ = button("Change relocation target…", &SymbolPage::rebind_reference);
    // Neither changes a relocation's target or addend: each records whether the relocation is weak.
    weak_repair_=button("Mark relocation as weak…",&SymbolPage::repair_weak_reference);weak_repair_->setObjectName("diffWeakRepair");
    weak_repair_->setToolTip("Records in the mapping that this relocation is weak, with the fallback from the weak record in your object. The relocation's target and addend are unchanged.");
    weak_repair_->setStatusTip(weak_repair_->toolTip());
    ordinary_repair_=button("Mark relocation as not weak…",&SymbolPage::review_ordinary_reference);ordinary_repair_->setObjectName("diffOrdinaryRepair");
    ordinary_repair_->setToolTip("Records in the mapping that this relocation is not weak, so no weak decision applies to it. Choose the mapping field, the default for a copy, or one copy. The relocation's target and addend are unchanged.");
    ordinary_repair_->setStatusTip(ordinary_repair_->toolTip());
    weak_separator_=chrome.separator();weak_end_separator_=chrome.separator();
    mask_=button("Mask these bytes…",&SymbolPage::mask_bytes);mask_->setObjectName("diffMaskBytes");
    replicated_review_=button("Review replicated group…",&SymbolPage::review_replicated_group);replicated_review_->setObjectName("diffReviewReplicated");
    replicated_review_->setToolTip("Opens the replicated groups, with the group of this symbol selected, to adopt or withdraw its policy. Each is one mapping edit that Undo reverses.");
    save_ = button("Save", [this] { if (!session_.busy()) session_.save("Save mapping"); });
    save_->setObjectName("diffSave"); save_->setShortcut(QKeySequence::Save);
    rename_->setObjectName("diffRenameSymbol"); accept_->setObjectName("diffAcceptReference"); rebind_->setObjectName("diffRebindReference");
    add_missing_ = button("Add the missing references…", &SymbolPage::add_missing_references);
    add_missing_->setObjectName("diffAddMissingReferences");
    add_missing_->setToolTip("Adds the references the original's bytes show and the mapping lacks, where your relocation points "
                             "at the same place. Shows them first. Undo removes them all.");
    add_missing_->setStatusTip(add_missing_->toolTip());
    // The status line and row explanation open on request, or when an action reports a failure.
    // A dock, so it can float beside the window and stay open while you move through rows.
    details_dock_ = new QDockWidget("Details", this); details_dock_->setObjectName("diffDetailsDock");
    details_ = new QWidget(details_dock_); details_->setObjectName("diffDetails");
    auto* details_layout = new QVBoxLayout(details_); details_layout->setContentsMargins(ui::panel_margins);
    for (auto* label : {status_, statistics_, record_scope_status_, view_status_}) details_layout->addWidget(label);
    explain_ = new QPlainTextEdit(details_); explain_->setObjectName("diffExplain"); explain_->setReadOnly(true); details_layout->addWidget(explain_);
    details_dock_->setWidget(details_); chrome.dock(Qt::BottomDockWidgetArea, details_dock_);
    details_dock_->installEventFilter(this); details_dock_->hide(); details_->hide();
    view_->set_focus_anchors(*sidebar_tabs_,*filter_,*symbols_);
    const auto segment = [this](const QString& words, const char* name) {
        auto* label = new QLabel(words, this); label->setObjectName(name); label->setTextFormat(Qt::PlainText);
        label->setContentsMargins(ui::status_item_margins); label->hide();return label;
    };
    build_chip_ = segment("Build in progress", "diffChipBuild");
    build_chip_->setToolTip("The comparison uses your object from before the build until the build ends.");
    unsaved_chip_ = segment("Mapping has unsaved changes", "diffChipUnsaved");
    unsaved_chip_->setToolTip("The mapping has changes that are not saved yet. File > Save saves them.");
    criteria_chip_ = segment("Custom criteria", "diffChipCriteria");
    criteria_chip_->setToolTip("Criteria or padding differ from the project default in Options.");
    masks_chip_ = segment("masks ignored", "diffChipMasks");
    status_summary_ = new ElidedLabel(this); status_summary_->setObjectName("diffStatusSummary"); status_summary_->setTextFormat(Qt::PlainText);
    row_position_ = new QLabel(this); row_position_->setObjectName("diffRowPosition");
    status_summary_->setContentsMargins(ui::status_item_margins); row_position_->setContentsMargins(ui::status_item_margins);
    chrome.status(status_summary_, 1);
    for (auto* value : {build_chip_, unsaved_chip_, criteria_chip_, masks_chip_}) chrome.status(value, 0, true);
    chrome.status(row_position_, 0, true);
    auto shortcut = [&](QKeySequence key, auto slot) { auto* action = new QAction(this); action->setObjectName("diffShortcut_" + key.toString(QKeySequence::PortableText)); action->setShortcut(key); chrome.shortcut(action); connect(action, &QAction::triggered, this, slot); };
    shortcut(QKeySequence(Qt::Key_Escape), [this] { view_->clear_highlight(); });
    auto* file_menu = chrome.menu("File"); file_menu->setObjectName("diffFileMenu");
    file_menu->addAction("Settings\u2026", this, [this] { open_settings(session_, &host_); })
        ->setObjectName("diffSettingsAction");
    file_menu->addAction(mirror_button(*choose, this));
    file_menu->addAction(mirror_button(*library, this));
    file_menu->addAction(mirror_button(*member_button_, this));
    file_menu->addAction(mirror_button(*choose_package, this));
    file_menu->addSeparator();
    auto* refresh_action = view_->refresh_action(this); refresh_action->setObjectName("diffRefreshAction"); refresh_action->setShortcut(Qt::Key_F5);
    file_menu->addAction(refresh_action);
    file_menu->addAction(save_);
    file_menu->addSeparator();
    file_menu->addAction("Close", QKeySequence::Close, &host_, &QWidget::close)->setObjectName("diffCloseAction");
    auto* edit_menu = chrome.menu("Edit"); edit_menu->setObjectName("diffEditMenu");
    undo_ = edit_menu->addAction("Undo", QKeySequence::Undo, this, [this] { if (!session_.busy()) session_.undo(); });
    undo_->setObjectName("diffUndo");
    redo_ = edit_menu->addAction("Redo", QKeySequence::Redo, this, [this] { if (!session_.busy()) session_.redo(); });
    redo_->setObjectName("diffRedo");
    edit_menu->addSeparator();
    copy_row_ = edit_menu->addAction("Copy row", QKeySequence::Copy, this, [this] {
        if (!result_) return;
        const auto row = view_->selection().row();
        if (row < 0 || row >= view_->row_count()) return;
        const auto& value = view_->projected_rows()[static_cast<std::size_t>(row)];
        QApplication::clipboard()->setText((value.target ? line_text(*value.target) : QString{}) + "\t" + (value.base ? line_text(*value.base) : QString{}));
    });
    copy_row_->setObjectName("diffCopyRow");
    edit_menu->addAction(copy_unified_);
    copy_id_ = edit_menu->addAction("Copy ID", this, &SymbolPage::copy_identifiers); copy_id_->setObjectName("diffCopyId");
    copy_id_->setToolTip("Copies the IDs of the original, the compiler copy and your object.");
    copy_field_name_ = edit_menu->addAction("Copy field's target name", this, [this] { copy_field(false); }); copy_field_name_->setObjectName("diffCopyFieldName");
    copy_field_name_->setToolTip("Copies the raw name a relocated field points at. Click the field first if the row has several.");
    copy_field_address_ = edit_menu->addAction("Copy field's target address", this, [this] { copy_field(true); }); copy_field_address_->setObjectName("diffCopyFieldAddress");
    copy_field_address_->setToolTip("Copies the original-image address a relocated field points at, where it is known.");
    copy_field_name_->setEnabled(false); copy_field_address_->setEnabled(false);
    copy_bytes_ = edit_menu->addAction("Copy bytes", this, [this] { view_->copy_bytes(); }); copy_bytes_->setObjectName("diffCopyBytes");
    copy_bytes_->setToolTip("Copies the instruction's bytes as hex, from the side you clicked.");
    copy_address_ = edit_menu->addAction("Copy address", this, [this] { view_->copy_address(); }); copy_address_->setObjectName("diffCopyAddress");
    copy_address_->setToolTip("Copies the instruction's address in the original, or its offset in your object's section, from the side you clicked.");
    // Edits to the mapping, as one shared undo step each. Only Applied mapping can make them.
    auto* mapping_menu = chrome.menu("Mapping"); mapping_menu->setObjectName("diffMappingMenu");
    mapping_menu->setToolTipsVisible(true);
    copy_mapping_name_=mapping_menu->addAction("Copy the mapping's name",this,[this]{
        const auto selected=selected_names();if(selected.empty() || !name_proposals_)return;
        QApplication::clipboard()->setText(text(name_proposals_->rows[selected.front()].current_name));
    });copy_mapping_name_->setObjectName("diffCopyMappingName");
    apply_names_=new QAction("Apply names in the mapping…",this);apply_names_->setObjectName("diffApplyNames");
    apply_names_->setShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_N));
    connect(apply_names_,&QAction::triggered,this,[this]{apply_names();});mapping_menu->addAction(apply_names_);
    pair_definition_ = new QAction("Pair with\u2026", this); pair_definition_->setObjectName("diffPairDefinition");
    pair_definition_->setToolTip("Chooses which mapped symbol the selected symbol of your object is, compares them and remembers the pair. Undo reverses it. Use it when the names differ.");
    connect(pair_definition_, &QAction::triggered, this, &SymbolPage::pair_definition);
    rename_->setToolTip("Changes the original symbol's raw linkage name in the mapping.");
    accept_->setToolTip("Restores one struck out relocation in the mapping.");
    accept_->setStatusTip(accept_->toolTip());
    rebind_->setToolTip("Makes this relocation point to another symbol. The destination address is unchanged.");
    rebind_->setStatusTip(rebind_->toolTip());
    mapping_menu->addAction(pair_definition_);
    // Stores the pair on screen in one step. It writes the same record as Pair with, so it sits under it.
    auto* remember_pair_action = mirror_button(*pair_, this);
    mapping_menu->addAction(remember_pair_action);
    // The workspace gives it the Object row's rule; a page outside the workspace has no object module to add to.
    add_to_module_ = new QAction("Add to module…", this); add_to_module_->setObjectName("diffAddToModule");
    add_to_module_->setVisible(false); add_to_module_->setEnabled(false);
    connect(add_to_module_, &QAction::triggered, this, [this] {
        update_add_to_module();
        if (add_to_module_->isEnabled()) emit addToModuleRequested(add_to_module_facts());
    });
    mapping_menu->addAction(add_to_module_);
    mapping_menu->addSeparator();
    for (auto* action : {rename_, accept_, rebind_, add_missing_}) mapping_menu->addAction(action);
    // Whether a relocation is weak: two sides of one decision, apart from the edits that change a relocation.
    mapping_menu->addSeparator();
    mapping_menu->addAction(weak_repair_); mapping_menu->addAction(ordinary_repair_);
    mapping_menu->addSeparator();
    mapping_menu->addActions({unit_weak_button_, weak_decisions_button_, weak_declaration_button_});
    mapping_menu->addSeparator(); mapping_menu->addAction(mask_);
    mapping_menu->addSeparator(); mapping_menu->addAction(replicated_review_);
    auto* view_menu = chrome.menu("View"); view_menu->setObjectName("diffViewMenu");
    auto* sidebar_action = view_menu->addAction("Sidebar"); sidebar_action->setObjectName("diffSidebarAction");
    sidebar_action->setCheckable(true); sidebar_action->setChecked(true);
    connect(sidebar_action, &QAction::toggled, sidebar, &QWidget::setVisible);
    details_action_ = view_menu->addAction("Details"); details_action_->setObjectName("diffDetailsAction");
    details_action_->setCheckable(true); details_action_->setToolTip("The full status line and the explanation of the current row (Ctrl+D).");
    details_action_->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_D));
    connect(details_action_, &QAction::toggled, this, [this](bool shown) { details_->setVisible(shown); details_dock_->setVisible(shown); });
    view_menu->addSeparator();
    view_menu->addAction("Previous difference", QKeySequence(Qt::CTRL | Qt::Key_Up), this, [this] { next_difference(false); })->setObjectName("diffPreviousDifferenceAction");
    view_menu->addAction("Next difference", QKeySequence(Qt::CTRL | Qt::Key_Down), this, [this] { next_difference(true); })->setObjectName("diffNextDifferenceAction");
    view_menu->addAction("Previous symbol", QKeySequence(Qt::ALT | Qt::Key_Up), this, [this] { step_symbol(false); })->setObjectName("diffPreviousSymbolAction");
    view_menu->addAction("Next symbol", QKeySequence(Qt::ALT | Qt::Key_Down), this, [this] { step_symbol(true); })->setObjectName("diffNextSymbolAction");
    // The header's two symbol buttons. Ctrl steps through differences, Alt through every symbol, Ctrl+Shift to the next symbol below 100%.
    for (const bool forward : {false, true}) {
        auto* unmatched = view_menu->addAction(forward ? "Next below 100%" : "Previous below 100%", QKeySequence(Qt::CTRL | Qt::SHIFT | (forward ? Qt::Key_Down : Qt::Key_Up)), this, [this, forward] { step_symbol(forward, true); });
        unmatched->setObjectName(forward ? "diffNextUnmatchedSymbol" : "diffPreviousUnmatchedSymbol");
        unmatched->setToolTip("Skips symbols that score 100%. It includes symbols with no score.");
        if (auto* button = view_->findChild<QToolButton*>(forward ? "diffNextSymbol" : "diffPreviousSymbol"))
            button->setToolTip(QString("Goes to the %1 symbol in the list that scores below 100% or has no score (%2). View > %3 symbol stops at every symbol.")
                                   .arg(forward ? "next" : "previous", unmatched->shortcut().toString(QKeySequence::NativeText), forward ? "Next" : "Previous"));
    }
    auto* follow_branch = view_menu->addAction("Follow branch", QKeySequence(Qt::CTRL | Qt::Key_J), this, [this] { view_->follow_branch(); });
    follow_branch->setObjectName("diffFollowBranch");
    follow_branch->setToolTip("Goes to the row this branch lands on (Ctrl+J). Clicking the row's → label does the same.");
    auto* branch_back = view_menu->addAction("Back from branch", QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_J), this, [this] { view_->branch_back(); });
    branch_back->setObjectName("diffBranchBack");
    branch_back->setToolTip("Returns to the row you followed a branch from (Ctrl+Shift+J).");
    sort_by_match_ = view_menu->addAction("Sort symbols by match"); sort_by_match_->setObjectName("diffSortByMatch"); sort_by_match_->setCheckable(true);
    sort_by_match_->setToolTip("Lists the lowest match scores first in each group, so the next symbol to work on is on top. Uses the scores from Refresh match scores.");
    sort_by_match_->setChecked(QSettings().value("diff/sortSymbolsByMatch", false).toBool());
    connect(sort_by_match_, &QAction::toggled, this, [this](bool on) { QSettings().setValue("diff/sortSymbolsByMatch", on); fill_symbols(); actions(); });
    view_menu->append([&](QMenu& menu) { view_->add_bytes_action(menu)->setObjectName("diffShowBytes"); });
    view_menu->addAction("Find symbol", QKeySequence(Qt::CTRL | Qt::Key_F), this, [this] { filter_->setFocus(); })->setObjectName("diffFindSymbolAction");
    view_menu->addAction("Move focus between symbols and rows", QKeySequence(Qt::Key_F6), this, [this] {
        if (view_->rows_have_focus()) (package_source() ? package_symbols_ : symbols_)->setFocus(); else view_->focus_rows();
    })->setObjectName("diffMoveFocusBetweenSymbolsAndRowsAction");
    visit_->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_M));
    view_menu->addActions({visit_, visit_operand_});
    view_menu->addSeparator();
    view_menu->addAction(mirror_checkbox(*show_padding_, this));
    view_menu->addAction(follow_); view_menu->addAction(follow_rows_);
    raw_names_ = view_menu->addAction("Show raw symbol names"); raw_names_->setObjectName("diffRawNames"); raw_names_->setCheckable(true);
    connect(raw_names_, &QAction::toggled, this, [this] { fill_symbols(); actions(); });
    view_menu->addSeparator();
    view_menu->append([](QMenu& menu) { add_theme_menu(menu); });
    auto* compare_menu = chrome.menu("Compare"); compare_menu->setObjectName("diffCompareMenu");
    auto* options_action = compare_menu->addAction("Options…", options_, &OptionsWindow::present);
    options_action->setObjectName("diffOptionsAction"); options_action->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_Comma));
    compare_menu->addSeparator();
    compare_menu->addAction(mirror_button(*preferences_, this)); compare_menu->addAction(remember_pair_action);
    compare_menu->addAction(mirror_button(*masks_, this));
    auto* unit_menu = chrome.menu("Object"); unit_menu->setObjectName("diffObjectMenu");
    unit_menu->addAction(mirror_button(*pdb_choose_, this)); unit_menu->addAction(mirror_button(*pdb_find_, this));
    unit_menu->addSeparator();
    auto* build_now = new QAction("Build the open object", this); build_now->setObjectName("diffBuildNow"); build_now->setShortcut(Qt::Key_F7);
    build_now->setToolTip("Builds the object open here. With no object open, runs Build everything. A command from a settings file asks once before it first runs (F7).");
    build_now->setEnabled(!root_.isEmpty());
    connect(build_now, &QAction::triggered, this, [this] { build_panel_->run(); });
    build_now_=build_now;
    auto* build_everything = new QAction("Build everything", this); build_everything->setObjectName("diffBuildEverything");
    build_everything->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_F7));
    build_everything->setToolTip("Runs the Build everything command (Ctrl+F7).");
    build_everything->setEnabled(!root_.isEmpty());
    connect(build_everything, &QAction::triggered, this, [this] { build_panel_->run_everything(); });
    build_everything_=build_everything;
    // A failure must not stay hidden when the build started from the button or the shortcut. The banner shows its first error.
    connect(build_panel_, &BuildPanel::finished, this, [this, build_dock, show_build_panel](bool success) {
        build_failed_ = !success; build_finished_ = success;
        build_error_text_.clear(); build_error_file_.reset(); build_error_line_ = 0; build_error_found_ = false;
        // A failed build of one unit is shown only with that unit; a failed project-wide command with any.
        build_failure_unit_ = build_panel_->built_unit();
        if (!success) {
            if (const auto error = build_panel_->first_error()) {
                build_error_text_ = error->text; build_error_file_ = error->file; build_error_line_ = error->line;
                build_error_found_ = true;
                banner_open_error_->setText("Open " + error->location);
            } else build_error_text_ = build_panel_->status_text();
        }
        // With an error line on the banner, the diff stays in view. Without one, the panel has what went wrong.
        if (!success && build_dock->isHidden() && !shows_build_error()) show_build_panel();
        actions();
    });
    open_source_ = new QAction("Open source file", this); open_source_->setObjectName("diffOpenSource");
    open_source_->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_E));
    open_source_->setToolTip("Opens your object's source file in the program Windows uses for it. The status bar says the line of the selected row when the object has line numbers (Ctrl+E).");
    connect(open_source_, &QAction::triggered, this, &SymbolPage::open_source);
    unit_menu->addAction(open_source_);
    unit_menu->addSeparator();
    unit_menu->addAction(build_now);
    unit_menu->addAction(build_everything);
    auto* set_up_action = unit_menu->addAction("Set up build commands…", build_panel_, &BuildPanel::open_setup);
    set_up_action->setObjectName("diffBuildSetUp");
    set_up_action->setToolTip("Opens Build commands: the commands, Run in, where they are saved, and approvals.");
    set_up_action->setEnabled(!root_.isEmpty());
    auto* panel_action = unit_menu->addAction("Build panel…", this, show_build_panel); panel_action->setObjectName("diffBuildPanelAction");
    banner_open_error_ = new QPushButton(banner_); banner_open_error_->setObjectName("diffBannerOpenError");
    banner_open_error_->setToolTip("Opens the file of the first error in the program Windows uses for it. The status bar says the line.");
    connect(banner_open_error_, &QPushButton::clicked, this, &SymbolPage::open_build_error);
    banner_->add_button(banner_open_error_);
    banner_open_error_->hide();
    banner_output_ = new QPushButton("Show build output", banner_); banner_output_->setObjectName("diffBannerOutput");
    connect(banner_output_, &QPushButton::clicked, this, show_build_panel);
    banner_->add_button(banner_output_);
    banner_copy_log_ = new QPushButton("Copy log", banner_); banner_copy_log_->setObjectName("diffBannerCopyLog");
    banner_copy_log_->setToolTip("Copies the build's output, as the Build panel shows it.");
    connect(banner_copy_log_, &QPushButton::clicked, this, [this] {
        if (!build_panel_) return;
        QApplication::clipboard()->setText(build_panel_->output_text());
        statusBar()->showMessage("Copied the build output.", 3000);
    });
    banner_->add_button(banner_copy_log_);
    banner_copy_log_->hide();
    banner_replicated_ = new QPushButton("Replicated groups…", banner_); banner_replicated_->setObjectName("diffBannerReplicated");
    connect(banner_replicated_, &QPushButton::clicked, this, &SymbolPage::review_replicated_group);
    banner_->add_button(banner_replicated_);
    panel_action->setToolTip("Shows the line Build runs for the open object, and the build output.");
    panel_action->setEnabled(!root_.isEmpty());
    unit_menu->addAction(types_button);
    connect(context_->project_scores().get(), &ProjectScores::unavailable, this, [this](const QString& problem) {
        if (project_row_) { set_status(problem, true); actions(); }
    });
    connect(context_->project_scores().get(), &ProjectScores::changed, this, [this] {
        project_options_pending_ = false;
        // A report from another scope does not replace this row's comparison.
        // Explicit changes in Symbol still go through refresh_project_row().
        if (project_row_ && !reads_suspended_ && !session_.busy() &&
            context_->project_scores()->frame_for_row(*project_row_basis_) != project_row_basis_->frame) {
            if (automatic_reads_visible())
                refresh_project_row();
            else
                refresh_on_focus_ = true;
        }
    });
    connect(&session_, &Session::infoChanged, this, [this] {
        if (session_.info().root != root_) return;
        update_build_context();
        if (object_scores_ || match_scores_) fill_symbols();
        if (package_source()) { actions(); return; }
        if (!automatic_reads_visible()) {
            refresh_on_focus_ |= bool(project_row_) || !selector_.empty();
            actions();
            return;
        }
        if (!session_.busy()) refresh(); else actions();
    });
    connect(&session_, &Session::busyChanged, this, [this](bool busy) {
        update_build_context();
        if (package_source()) { actions(); return; }
        if (busy && !loading_) {
            if (name_runner_)
                name_runner_->cancel();
            // It is compared again when the edit ends, so the scores read as out of date only if that has to wait for focus.
            ++request_; row_refresh_.reset(); runner_->cancel(); view_->cancel(); set_status("Mapping edit in progress…", status_out_of_date_ || reads_suspended_, Failure::None, true);
        } else if (!busy) {
            // This fallback is for commands that did not publish a different revision.
            const auto request = request_, generation = session_.info().generation;
            QTimer::singleShot(0, this, [this, request, generation] {
                if (!session_.busy() && request_ == request && session_.info().generation == generation) {
                    if (automatic_reads_visible())
                        refresh();
                    else
                        refresh_on_focus_ |= bool(project_row_) || !selector_.empty();
                }
            });
        }
        actions();
    });
    connect(qApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState state) {set_application_active(state==Qt::ApplicationActive); });

    symbols_->setFocus();
    actions();
}
bool SymbolPage::automatic_reads_visible() const
{
    return !property("workspacePage").toBool() || isVisible() || reads_while_hidden_;
}
void SymbolPage::set_reads_while_hidden(bool reads)
{
    reads_while_hidden_ = reads;
}
void SymbolPage::refresh_open_row()
{
    if (project_row_)
        refresh_project_row();
}

void SymbolPage::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    if (!property("workspacePage").toBool() || !refresh_on_focus_ || reads_suspended_ || build_active_)
        return;
    const auto request = request_;
    QTimer::singleShot(0, this, [this, request] {
        // An explicit symbol selection made while opening the page takes priority.
        if (!automatic_reads_visible() || reads_suspended_ || build_active_)
            return;
        if (!std::exchange(refresh_on_focus_, false) || request != request_)
            return;
        if (project_row_)
            refresh_project_row();
        else
            reload_inputs();
    });
}

void SymbolPage::set_application_active(bool active)
{
    if (!automatic_reads_visible()) {
        reads_suspended_ = !active;
        refresh_on_focus_ |= bool(project_row_) || !selector_.empty() || package_source();
        actions();
        return;
    }
        if (active) {
            const bool returned = std::exchange(application_inactive_, false) || reads_suspended_;
            reads_suspended_ = false;
            // Coming back reads an input again only when it changed.
            if (!returned || refresh_on_focus_ || !base_ || package_source() || base_stamp() != base_stamp_) { refresh_on_focus_ = false; reload_inputs(); }
            else { update_object_scores(); actions(); }
        } else {
            // Another application, often the compiler, has focus: what is running finishes, and nothing new starts,
            // except the refresh of the open row of the workspace: its object is compared when it is rebuilt.
            application_inactive_ = true;
            reads_suspended_ = !(property("workspacePage").toBool() && project_row_);
            actions();
        }
}

void SymbolPage::share_raw_names(QAction* shared)
{
    auto* local = raw_names_;
    chrome_->replace(local,shared);
    delete local;
    raw_names_ = shared;
    connect(raw_names_, &QAction::toggled, this, [this] { fill_symbols(); actions(); });
    fill_symbols(); actions();
}
void SymbolPage::share_refresh_scores(QAction* shared)
{
    refresh_scores_ = shared;
    if (!property("workspacePage").toBool())
        chrome_->insert_before("diffViewMenu", sort_by_match_, shared);
    connect(shared, &QAction::changed, units_compare_, [this] { units_compare_->setEnabled(refresh_scores_->isEnabled()); });
    units_compare_->setEnabled(shared->isEnabled());
    units_compare_->setVisible(!unit_scores_);
}
void SymbolPage::set_scores_activity(const QString& message, bool failed)
{
    scores_activity_->setText(message);
    scores_activity_->setVisible(!message.isEmpty());
    ui::set_text_tone(*scores_activity_, failed ? ui::TextTone::Error : ui::TextTone::Muted);
    const bool running = !message.isEmpty() && !failed;
    units_compare_->setDisabled(running || (refresh_scores_ && !refresh_scores_->isEnabled()));
    set_empty_text(*units_list_, running ? QStringLiteral("Comparing your objects…")
                                         : QStringLiteral("No object compared yet. Choose the objects folder, or press Compare everything."));
}
void SymbolPage::set_unit_scores(std::shared_ptr<const std::vector<diff::UnitOverview>> units)
{
    unit_scores_ = std::move(units);
    units_compare_->setVisible(!unit_scores_ && refresh_scores_);
    fill_units();
    fill_symbols();
}
namespace {
// One folder of the Units list and what is under it.
struct UnitFolder {
    QString name, path;
    std::map<QString, UnitFolder> folders;
    std::vector<const diff::UnitOverview*> units;
    std::optional<std::uint32_t> first_rva;
    diff::MeasuredProgress measured;
    std::size_t count = 0;
};
QString unit_origin_group(const diff::UnitOverview& unit)
{
    const auto& origin = unit.state == "library" ? unit.state : unit.origin;
    if (origin == "library") return QStringLiteral("Library");
    if (origin == "import-library") return QStringLiteral("Import library");
    if (origin == "resources") return QStringLiteral("Resources");
    if (origin == "linker") return QStringLiteral("Linker");
    return {};
}
void add_to_folder(UnitFolder& folder, const QStringList& parts, qsizetype depth, const diff::UnitOverview& unit)
{
    ++folder.count;
    folder.measured += unit.measured;
    if (unit.first_rva && (!folder.first_rva || *unit.first_rva < *folder.first_rva)) folder.first_rva = unit.first_rva;
    if (depth + 1 >= parts.size()) { folder.units.push_back(&unit); return; }
    auto& child = folder.folders[parts[depth]];
    if (child.name.isEmpty()) { child.name = parts[depth]; child.path = folder.path.isEmpty() ? parts[depth] : folder.path + u'/' + parts[depth]; }
    add_to_folder(child, parts, depth + 1, unit);
}
}
std::set<StableId> SymbolPage::complete_units() const
{
    std::set<StableId> complete;
    for (const auto& [id, settings] : (session_.info().object_settings?session_.info().object_settings->units:session_.info().diff_configuration.units()))
        if (settings.complete) complete.insert(id);
    return complete;
}
void SymbolPage::fill_units()
{
    // The list reads no object file: every score here came from the last refresh.
    units_list_->clear();
    shown_complete_units_ = complete_units();
    if (!unit_scores_) return;
    const auto query = sidebar_tabs_->currentIndex() == 1 ? filter_->text() : QString{};
    const auto order = unit_order_->currentData().toString();
    UnitFolder root;
    for (const auto& unit : *unit_scores_) {
        const auto name = text(unit.name);
        if (!query.isEmpty() && !name.contains(query, Qt::CaseInsensitive)) continue;
        // A unit no object made reads apart, under how it got here.
        auto parts = name.split(u'/');
        if (const auto group = unit_origin_group(unit); !group.isEmpty()) parts.prepend(group);
        add_to_folder(root, parts, 0, unit);
    }
    // Folders and units take turns in one order, so the list reads the way the executable does.
    struct Entry { const UnitFolder* folder; const diff::UnitOverview* unit; QString name; std::optional<std::uint32_t> first_rva; std::optional<double> match; };
    const auto list = [&](const auto& self, const UnitFolder& folder, int depth) -> void {
        std::vector<Entry> entries;
        for (const auto& [name, child] : folder.folders) entries.push_back({&child, nullptr, name, child.first_rva, child.measured.match_percent()});
        for (const auto* unit : folder.units) {
            const auto name = text(unit->name);
            entries.push_back({nullptr, unit, name.mid(name.lastIndexOf(u'/') + 1), unit->first_rva, unit->measured.match_percent()});
        }
        // A row with no address or no score goes last: nothing says where it belongs. Names settle every tie.
        const auto by_name = [](const Entry& left, const Entry& right) { return QString::compare(left.name, right.name, Qt::CaseInsensitive) < 0; };
        std::ranges::sort(entries, [&](const Entry& left, const Entry& right) {
            if (order == QLatin1String("binary")) {
                const auto a = left.first_rva.value_or(UINT32_MAX), b = right.first_rva.value_or(UINT32_MAX);
                if (a != b) return a < b;
            } else if (order == QLatin1String("match")) {
                const auto a = left.match.value_or(101.0), b = right.match.value_or(101.0);
                if (a != b) return a < b;
            }
            return by_name(left, right);
        });
        for (const auto& entry : entries) {
            if (entry.folder) {
                const auto& child = *entry.folder;
                const bool collapsed = query.isEmpty() && collapsed_unit_folders_.contains(child.path);
                auto* heading = new QListWidgetItem(QString("%1 %2  %3").arg(collapsed ? QStringLiteral("▸") : QStringLiteral("▾"), child.name).arg(child.count), units_list_);
                heading->setFlags(Qt::ItemIsEnabled);
                heading->setData(SymbolListDelegate::section_role, true); heading->setData(Qt::UserRole + 4, child.path);
                heading->setData(SymbolListDelegate::depth_role, depth);
                if (const auto score = child.measured.match_percent()) {
                    heading->setData(SymbolListDelegate::note_role, QString::number(static_cast<int>(*score)) + '%');
                    heading->setToolTip(child.path.toHtmlEscaped() + "<br>" + text(diff::measured_text(child.measured)).replace("; ", " · "));
                }
                if (!collapsed) self(self, child, depth + 1);
                continue;
            }
            const auto* unit = entry.unit;
            const bool declared_complete = shown_complete_units_.contains(unit->id);
            auto* item = new QListWidgetItem(declared_complete ? entry.name + QStringLiteral(" ✓") : entry.name, units_list_);
            item->setData(Qt::UserRole, text(unit->id));
            item->setData(SymbolListDelegate::depth_role, depth);
            auto tip = text(unit->name).toHtmlEscaped();
            if (declared_complete) tip += QStringLiteral("<br>Marked done.");
            if (const auto score = unit->measured.match_percent()) {
                item->setData(SymbolListDelegate::score_role, *score);
                item->setData(SymbolListDelegate::uncertain_role, unit->measured.not_settled != 0);
                item->setData(SymbolListDelegate::incomplete_role, unit->state == "incomplete");
                tip += "<br>" + text(diff::measured_text(unit->measured)).replace("; ", " · ");
            } else {
                const bool not_built = unit->state == "not-built";
                const bool no_object = !unit->origin.empty();
                item->setData(SymbolListDelegate::note_role, no_object ? QStringLiteral("no object") : not_built ? QStringLiteral("object not found") : QStringLiteral("no code"));
                tip += no_object ? QStringLiteral("<br>No score: no object makes these bytes, so nothing here waits to be built.")
                       : not_built ? QStringLiteral("<br>No score: its object is not in the objects folder. Build it (F7).") : QStringLiteral("<br>No code to score.");
            }
            item->setToolTip(tip);
        }
    };
    list(list, root, 0);
}
void SymbolPage::open_unit(const QString& id)
{
    unit_open_problem_.clear();
    QPointer<SymbolPage> self(this);
    session_.read_diff_unit(utf8(id), [self](DiffUnitCapture capture) {
        if (!self || !capture.unit) return;
        if (!blocked_network_paths(capture.revision.diff_configuration(), QString::fromStdU16String(capture.revision.root().u16string())).isEmpty()) {
            self->set_status("Network path from the settings file. Open settings and press Use it.");
            self->settings_hint_ = true;
            self->actions();
            return;
        }
        const auto configured = diff::configured_object_path(capture.revision, capture.unit->id);
        if (!configured) {
            self->unit_open_problem_ = QStringLiteral("No objects folder is set, so %1 cannot be opened. Open settings "
                                                    "and choose the objects folder.")
                                           .arg(text(capture.unit->object_path));
            self->actions();
            return;
        }
        self->sidebar_tabs_->setCurrentIndex(0);
        self->selector_.clear(); self->selector_is_id_ = false; self->base_symbol_.reset(); self->target_->clear();
        const auto unit = text(capture.unit->id);
        self->open_base(QString::fromStdU16String(configured->u16string()));
        self->opened_unit_ = unit;
    }, static_cast<DiffTargetSource>(view_->source()), true);
}
void SymbolPage::set_match_scores(std::shared_ptr<const ReportSymbolScores> scores)
{
    match_scores_ = std::move(scores);
    match_scores_time_ = QDateTime::currentDateTime();
    match_scores_generation_ = session_.info().generation;match_scores_base_=base_;
    symbol_delegate_->set_show_scores(match_scores_ || object_scores_);
    fill_symbols();
}
QString SymbolPage::open_unit_id() const
{
    if (!opened_unit_.isEmpty()) return opened_unit_;
    if (unit_scores_ && !path_.isEmpty()) {
        const auto path = QDir::fromNativeSeparators(path_);
        for (const auto& unit : *unit_scores_) {
            if (unit.object_path.empty()) continue;
            const auto object = QDir::fromNativeSeparators(text(unit.object_path));
            if (path.compare(object, Qt::CaseInsensitive) == 0 || path.endsWith(u'/' + object, Qt::CaseInsensitive)) return text(unit.id);
        }
    }
    return capture_.input && capture_.revision.valid() ? text(ProjectScores::unit(capture_.revision, *capture_.input)) : QString{};
}
QString SymbolPage::module_name(QString unit_id) const
{
    if (unit_id.isEmpty() && capture_.input && capture_.revision.valid()) {
        try {
            unit_id = text(ProjectScores::unit(capture_.revision, *capture_.input));
        } catch (const std::exception&) {
        }
    }
    // An object's ID is no module name: the mapping says which module lists the object.
    const auto& summaries = session_.info().module_summaries;
    for (const auto& summary : summaries) {
        if (text(summary.id) == unit_id) return summary.name;
        for (const auto& unit : summary.units)
            if (text(unit.first) == unit_id) return summary.name;
    }
    QString module_id;
    if (unit_scores_)
        for (const auto& unit : *unit_scores_)
            if (text(unit.id) == unit_id && !unit.module_id.empty()) module_id = text(unit.module_id);
    if (module_id.isEmpty() && capture_.revision.valid()) {
        try {
            module_id = text(resolve_comparison_unit(capture_.revision, utf8(unit_id)).module_id);
        } catch (const std::exception&) {
        }
    }
    for (const auto& summary : summaries)
        if (text(summary.id) == module_id) return summary.name;
    return {};
}
QString SymbolPage::object_label() const
{
    auto file = path_.isEmpty() ? QStringLiteral("No object chosen") : QFileInfo(path_).fileName();
    if (archive_ && archive_member_) file += " : " + archive_member_label(archive_->members()[*archive_member_].name);
    return file;
}
const UnitSymbolScores* SymbolPage::list_scores(const QString& unit_id) const
{
    // Live rows use the image result. A saved report remains readable without the original image.
    if (object_scores_) return object_scores_.get();
    if (!session_.info().has_image && match_scores_)
        if (const auto found = match_scores_->units.constFind(unit_id); found != match_scores_->units.cend()) return &*found;
    return nullptr;
}
SymbolPage::SymbolRowScore SymbolPage::symbol_score(const QString& raw_name, const QString& unit_id) const
{
    const auto* unit = list_scores(unit_id);
    const auto own = unit ? unit->by_name.constFind(raw_name) : MatchScores::const_iterator{};
    const bool has_own = unit && own != unit->by_name.cend();
    // Rebuilt-only rows: no pair here, a copy the mapping gives another module, or a row marked not in the original.
    const bool one_sided = has_own && (own->state == QLatin1String("base-only") || own->state == QLatin1String("discarded-duplicate") ||
                                       own->state == QLatin1String("not-in-original"));
    if (has_own && !one_sided) {
        const bool numbered=(capture_.input && diff::bare_numbered_name(capture_.input->name))
            || (base_ && base_symbol_ && *base_symbol_<base_->symbols().size() && diff::bare_numbered_name(base_->symbols()[*base_symbol_].name));
        const bool stale = numbered && (unit == object_scores_.get()
            ? object_scores_base_ != base_ || object_scores_generation_ != session_.info().generation
                || (capture_.input && capture_.revision.valid() && (object_scores_result_key_!=object_score_key(capture_)
                    || capture_.source!=static_cast<DiffTargetSource>(view_->source())))
            : match_scores_generation_ != session_.info().generation || match_scores_base_ != base_);
        if (!stale && !own->unproven.isEmpty())
            return {own->strict, own->state, QStringLiteral("not proven"), own->unproven};
        return {own->strict, own->state, stale ? QStringLiteral("out of date") : QString{},
            stale ? QStringLiteral("The object or mapping changed. These scores are out of date until the comparison finishes.") : QString{}};
    }
    // An offline report can still say which unit kept its copy.
    if (!session_.info().has_image && match_scores_)
        if (const auto owner = match_scores_->owners.constFind(raw_name); owner != match_scores_->owners.cend() && owner->unit_id != unit_id)
            return {owner->score.strict, owner->score.state, owner->unit_name,
                    QStringLiteral("The linker used the copy from %1, where the mapping has it. This object has its own copy.").arg(owner->unit_name)};
    if (has_own && own->state == QLatin1String("not-in-original"))
        return {std::nullopt, own->state, state_label(own->state),
                QStringLiteral("A diff/own.csv mark says the original has no such definition. It is not scored.")};
    if (has_own && own->state == QLatin1String("discarded-duplicate"))
        return {std::nullopt, own->state, QStringLiteral("discarded copy"),
                QStringLiteral("The mapping gives this name to another module, and the linker selects one copy. This copy is not scored.")};
    if (has_own) {
        const bool elsewhere = unit->elsewhere.contains(raw_name);
        return {std::nullopt, own->state, elsewhere ? QStringLiteral("elsewhere") : QStringLiteral("no pair"), rebuilt_only_reason(raw_name, unit_id)};
    }
    return {};
}
QString SymbolPage::rebuilt_only_reason(const QString& raw_name, const QString& unit_id) const
{
    if (const auto* unit = list_scores(unit_id))
        if (const auto where = unit->elsewhere.constFind(raw_name); where != unit->elsewhere.cend()) {
            const auto address = QStringLiteral("0x%1").arg(session_.info().image_base + where->rva, 0, 16);
            return where->symbol.isEmpty()
                ? QStringLiteral("Relocations to this symbol point to %1 in the original. This object has no symbol there.").arg(address)
                : QStringLiteral("Relocations to this symbol point to %1 in the original, where %2 is. The symbol has no row of its own here.").arg(address, where->symbol);
        }
    return QStringLiteral("This object defines it, and nothing in the original is paired with it.");
}
void SymbolPage::watch_object()
{
    const auto directory = native_path(path_).parent_path();
    if (object_watch_ && directory == object_watch_directory_ && object_watch_->problem().isEmpty())
        return;
    object_watch_directory_ = directory;
    const bool remote = network_path(QString::fromStdU16String(directory.u16string()));
    std::error_code gone;
    if (!remote && !std::filesystem::exists(directory, gone)) {
        // The page says that the object is missing. The next comparison of it watches the new folder.
        object_watch_.reset();
        return;
    }
    object_watch_ = std::make_unique<SourceChangeWatcher>(std::vector{directory}, [this, remote](std::vector<std::filesystem::path> paths, bool rescan) {
        const auto path = native_path(path_);
        const bool changed = remote
            ? rescan || std::ranges::find(paths, path.lexically_normal()) != paths.end()
            : input_stamp(std::span(&path, 1), {}, nullptr) != base_stamp_[0];
        if (!loading_ && !build_active_ && base_ && !package_source() && changed) {
            object_changed_ = true;
            actions();
            // The open function is compared again on its own while the object's comparison runs.
            std::error_code missing;
            if (property("workspacePage").toBool() && isVisible() && !reads_suspended_ && project_row_ &&
                project_row_basis_ && provisional_eligible(*project_row_basis_) && !session_.busy() &&
                (remote || std::filesystem::exists(path, missing))) {
                set_waiting_status("Your object changed. Comparing this function again…");
                compare_open_row_directly(true);
            }
            if (property("workspacePage").toBool() && isVisible() && !reads_suspended_ &&
                !project_row_ && !context_->project_scores()->frame()) {
                std::error_code error;
                if (remote || std::filesystem::exists(path, error))
                    reload_inputs();
                else if (!error) {
                    ++request_;
                    set_status("The object is gone. Choose another object.", true);
                    actions();
                }
            }
        }
    }, this);
    connect(object_watch_.get(), &SourceChangeWatcher::problemChanged, this, [this, remote] {
        std::error_code error;
        if (!remote && !std::filesystem::exists(object_watch_directory_, error))
            QTimer::singleShot(0, this, [this] { watch_object(); update_chrome(); });
        update_chrome();
    });
}
SymbolPage::BaseStamp SymbolPage::base_stamp() const
{
    BaseStamp stamp;
    const std::array paths{path_, pdb_path_};
    for (std::size_t at = 0; at < paths.size(); ++at)
        if (!paths[at].isEmpty() && !network_path(paths[at])) {
            const std::array file{native_path(paths[at])};
            stamp[at] = input_stamp(file, {}, nullptr);
        }
    return stamp;
}
DiffPreferences SymbolPage::report_preferences(const ProjectReadView& revision) const
{
    DiffPreferences value;
    value.name = names_->isChecked(); value.mapped_address = addresses_->isChecked(); value.data_value = values_->isChecked();
    value.addend = addends_->isChecked(); value.storage = storage_->isChecked(); value.type = types_->isChecked();
    value.relax_externals = externs_->isChecked();
    (void)revision;
    value.padding = std::string(diff::padding_policy_name(static_cast<diff::PaddingPolicy>(padding_policy_->currentData().toInt())));
    return value;
}
QString SymbolPage::object_score_key(const DiffTargetCapture& capture) const
{
    const auto unit=ProjectScores::unit(capture.revision,*capture.input);
    const auto preferences=report_preferences(capture.revision);
    return QStringList{path_, QString::number(base_request_), base_built_.toString(Qt::ISODateWithMs), text(base_->sha256()), text(unit), QString::number(capture.generation),
        capture.source==DiffTargetSource::Saved?text(capture.revision.digest()):QString{},
        QString::number(static_cast<int>(capture.source)), QString::number(ignore_masks_->isChecked()), text(preferences.padding),
        QString("%1%2%3%4%5%6%7").arg(preferences.name).arg(preferences.mapped_address).arg(preferences.data_value).arg(preferences.addend)
            .arg(preferences.storage).arg(preferences.type).arg(preferences.relax_externals)}.join(u'|');
}
std::shared_ptr<ObjectScoreTask> SymbolPage::object_score_task(const DiffTargetCapture& capture)
{
    object_score_capture_=capture;
    const auto key=object_score_key(capture);
    if(scores_generation_!=capture.generation || scores_base_request_!=base_request_) {
        scores_tasks_.clear();scores_task_.reset();scores_generation_=capture.generation;scores_base_request_=base_request_;
    }
    scores_task_key_=key;
    if(const auto found=scores_tasks_.find(key);found!=scores_tasks_.end())return scores_task_=found->second;
    scores_task_key_=key;
    scores_task_=std::make_shared<ObjectScoreTask>([capture, base=base_, path=path_, preferences=report_preferences(capture.revision),
        masks=ignore_masks_->isChecked()?std::optional(false):std::optional<bool>{}, stop=scores_stop_.get_token()] {
        return ProjectScores::object_scores(capture, base, path, preferences, masks, stop);
    });
    scores_tasks_.emplace(key,scores_task_);
    return scores_task_;
}
void SymbolPage::before_object_scores(std::function<void()> hook)
{
    if(!scores_task_||scores_task_->calls.load())throw std::logic_error("The object report has already started");
    scores_task_->before=std::move(hook);
}
std::pair<unsigned,unsigned> SymbolPage::object_score_work() const
{
    return scores_task_?std::pair{scores_task_->calls.load(),scores_task_->runs.load()}:std::pair<unsigned,unsigned>{};
}
void SymbolPage::update_object_scores()
{
    // Compares this object's definitions the way the header does, so the sidebar and the header agree.
    const auto capture=object_score_capture_;
    if (!automatic_reads_visible() || package_source() || archive_ || !base_ || !capture.input || !capture.image ||
        path_.isEmpty() || reads_suspended_ || build_active_
        || session_.busy() || capture.generation!=session_.info().generation || capture.source!=static_cast<DiffTargetSource>(view_->source())
        || scores_base_request_!=base_request_) return;
    const auto unit = ProjectScores::unit(capture.revision, *capture.input);
    if (unit.empty()) return;
    const auto key=object_score_key(capture);
    if(key==object_scores_result_key_ && object_scores_base_==base_ && object_scores_generation_==capture.generation)return;
    if(key==object_scores_key_ && object_score_runner_->active())return;
    object_scores_key_=key;const auto request=++object_scores_request_;
    const auto task=object_score_task(capture);
    auto scores=std::make_shared<std::shared_ptr<const UnitSymbolScores>>();
    QPointer<SymbolPage> self(this);const auto scored_base=base_;const auto scored_generation=capture.generation;
    object_score_runner_->submit([task,scores](std::stop_token){*scores=task->get();},
        [self,request,scores,scored_base,scored_generation,key](std::exception_ptr error,auto) {
            if(!self || request!=self->object_scores_request_ || error)return;
            const auto& capture=self->object_score_capture_;
            if(!capture.input || !capture.revision.valid() || self->session_.busy()
                || self->root_!=self->session_.info().root || scored_generation!=self->session_.info().generation || scored_base!=self->base_
                || capture.source!=static_cast<DiffTargetSource>(self->view_->source()) || key!=self->object_score_key(capture))return;
            const bool changed=self->object_scores_!=*scores || self->object_scores_base_!=scored_base || self->object_scores_generation_!=scored_generation;
            self->object_scores_=*scores;self->object_scores_base_=scored_base;self->object_scores_generation_=scored_generation;self->object_scores_result_key_=key;
            if(changed){self->symbol_delegate_->set_show_scores(true);self->fill_symbols();}
        });
}

void SymbolPage::fill_symbols()
{
    if (!base_) return;
    if (symbol_labels_base_ != base_) {
        symbol_labels_base_ = base_;
        symbol_labels_.assign(base_->symbols().size(), QString{});
    }
    // After a refill the user's place is the same: the row at the top of the view and the current row, found again by identity.
    const auto identity_at = [&](const QListWidgetItem* item) { return item ? item->data(SymbolListDelegate::identity_role).toString() : QString{}; };
    const auto top_identity = identity_at(symbols_->itemAt(QPoint(0, 0)));
    const auto current_identity = identity_at(symbols_->currentItem());
    const auto previous_scroll = symbols_->verticalScrollBar()->value();
    filling_ = true; symbols_->clear();
    QHash<QString, int> seen_names;
    const auto identify = [&](QListWidgetItem* item, const QString& identity) {
        item->setData(SymbolListDelegate::identity_role, identity);
    };
    const auto query = filter_->text();
    const bool raw = raw_names_->isChecked();
    const auto unit_id = open_unit_id();
    const auto* listed_scores = list_scores(unit_id);
    std::array<std::vector<std::size_t>, 4> sections;
    for (std::size_t i = 0; i < base_->symbols().size(); ++i) {
        const auto& symbol = base_->symbols()[i];
        if ((!symbol.section && symbol.location != diff::Location::Common) || symbol.section_symbol
            || (symbol.section && base_->sections()[*symbol.section].storage == diff::Storage::Metadata)) continue;
        // A label is part of something else, unless it's what a cleanup in the original pairs with.
        if (symbol.marker() && !(listed_scores && listed_scores->linked.contains(text(symbol.name)))) continue;
        if (symbol_labels_[i].isEmpty()) symbol_labels_[i] = readable_symbol_name(text(symbol.name));
        if (!query.isEmpty() && !text(symbol.name).contains(query, Qt::CaseInsensitive)
            && !symbol_labels_[i].contains(query, Qt::CaseInsensitive)) continue;
        const auto storage = symbol.section ? base_->sections()[*symbol.section].storage : diff::Storage::Bss;
        sections[storage == diff::Storage::Code ? 0 : storage == diff::Storage::ReadOnlyData ? 1 : storage == diff::Storage::Data ? 2 : 3].push_back(i);
    }
    const std::array<const char*, 4> titles{"Code", "Read-only data", "Data", "BSS"};
    for (int section = 0; section < 4; ++section) {
        if (sections[section].empty()) continue;
        const bool collapsed = collapsed_sections_.contains(section);
        // A row's dot is easy to pass over when the score beside it reads 100%.
        qsizetype unsettled = 0;
        for (const auto i : sections[section])
            if (const auto found = symbol_score(text(base_->symbols()[i].name), unit_id); found.strict && *found.strict >= 100.0 && match_state_uncertain(found.state)) ++unsettled;
        auto* heading = new QListWidgetItem(QString("%1 %2  %3").arg(collapsed ? QStringLiteral("▸") : QStringLiteral("▾"), titles[section]).arg(sections[section].size())
            + (unsettled ? QString(" · %1 may change").arg(unsettled) : QString{}), symbols_);
        if (unsettled) heading->setToolTip("These score 100%, but the comparison is unfinished or the size is unconfirmed, so the score can still change.");
        heading->setFlags(Qt::ItemIsEnabled);
        heading->setData(SymbolListDelegate::section_role, true); heading->setData(Qt::UserRole + 4, section);
        identify(heading, QString("section:%1").arg(section));
        if (collapsed) continue;
        if (sort_by_match_ && sort_by_match_->isChecked() && (match_scores_ || object_scores_)) {
            // A symbol with no score yet goes last: nothing says it needs work first.
            std::vector<std::pair<double, std::size_t>> ranked;
            for (const auto i : sections[section]) {
                ranked.emplace_back(symbol_score(text(base_->symbols()[i].name), unit_id).strict.value_or(101.0), i);
            }
            std::ranges::stable_sort(ranked, {}, [](const auto& entry) { return entry.first; });
            for (std::size_t n = 0; n < ranked.size(); ++n) sections[section][n] = ranked[n].second;
        }
        for (const auto i : sections[section]) {
            const auto raw_name = text(base_->symbols()[i].name);
            auto* item = new QListWidgetItem(printable_symbol_name(raw ? raw_name : symbol_labels_[i]), symbols_);
            item->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(i)); item->setToolTip(raw_name.left(16384).toHtmlEscaped());
            identify(item, QString("symbol:%1:").arg(seen_names[raw_name]++) + raw_name);
            const auto found = symbol_score(raw_name, unit_id);
            if (found.strict) {
                item->setData(SymbolListDelegate::score_role, *found.strict);
                item->setToolTip(item->toolTip() + "<br>" + text(diff::format_percent(*found.strict)) + "% match");
                item->setData(SymbolListDelegate::uncertain_role, match_state_uncertain(found.state));
                item->setData(SymbolListDelegate::incomplete_role, found.state.contains(QLatin1String("incomplete")));
                if (match_state_uncertain(found.state))
                    item->setToolTip(item->toolTip() + "<br>Amber dot: this comparison is unfinished or its size is unconfirmed, so the score can change.");
            }
            if (!found.note.isEmpty()) {
                item->setData(SymbolListDelegate::note_role, found.note);
                item->setToolTip(item->toolTip() + "<br>" + found.tip.toHtmlEscaped());
            }
        }
    }
    // What the mapping gives this unit and the object lacks: a function not written yet, for instance.
    const UnitSymbolScores* unit_scores = package_source() ? nullptr : object_scores_.get();
    if (!unit_scores && !session_.info().has_image && match_scores_ && !package_source())
        if (const auto found = match_scores_->units.constFind(unit_id); found != match_scores_->units.cend()) unit_scores = &*found;
    if (unit_scores) {
        // The report may be older than this object, which may define one by now.
        QSet<QString> defined;
        for (const auto& definition : base_->symbols()) defined.insert(text(definition.name));
        std::vector<const OriginalOnlySymbol*> originals;
        for (const auto& symbol : unit_scores->original_only) {
            // A number repeats between builds, so the same one in this object isn't this definition.
            if (unit_scores != object_scores_.get() && defined.contains(symbol.name) &&
                !diff::bare_numbered_name(symbol.name.toStdString())) continue;
            if (query.isEmpty() || symbol.name.contains(query, Qt::CaseInsensitive) || readable_symbol_name(symbol.name).contains(query, Qt::CaseInsensitive))
                originals.push_back(&symbol);
        }
        if (!originals.empty()) {
            constexpr int originals_section = 4;
            const bool collapsed = collapsed_sections_.contains(originals_section);
            auto* heading = new QListWidgetItem(QString("%1 Not in this object  %2").arg(collapsed ? QStringLiteral("▸") : QStringLiteral("▾")).arg(originals.size()), symbols_);
            heading->setToolTip(QString("Module %1 owns these, but this object does not define them. They may be in another object.").arg(module_name(unit_id)));
            heading->setFlags(Qt::ItemIsEnabled);
            heading->setData(SymbolListDelegate::section_role, true); heading->setData(Qt::UserRole + 4, originals_section);
            identify(heading, QString("section:%1").arg(originals_section));
            if (!collapsed)
                for (const auto* symbol : originals) {
                    auto* item = new QListWidgetItem(printable_symbol_name(raw ? symbol->name : readable_symbol_name(symbol->name)), symbols_);
                    item->setData(SymbolListDelegate::original_symbol_role, symbol->id);
                    identify(item, "original:" + symbol->id);
                    item->setData(SymbolListDelegate::note_role, QStringLiteral("not in your object"));
                    item->setToolTip(symbol->name.left(16384).toHtmlEscaped());
                }
        }
    }
    QListWidgetItem *top = nullptr, *current = nullptr;
    for (int row = 0; row < symbols_->count() && (!top_identity.isEmpty() || !current_identity.isEmpty()); ++row) {
        auto* item = symbols_->item(row);
        const auto identity = identity_at(item);
        if (!top && !top_identity.isEmpty() && identity == top_identity) top = item;
        if (!current && !current_identity.isEmpty() && identity == current_identity) current = item;
    }
    // Lay the rows out now, so the scroll range is there for the position set below.
    if (!top_identity.isEmpty() || !current_identity.isEmpty()) symbols_->doItemsLayout();
    if (current) symbols_->setCurrentItem(current);
    if (top) symbols_->scrollToItem(top, QAbstractItemView::PositionAtTop);
    else symbols_->verticalScrollBar()->setValue(previous_scroll);
    filling_ = false;
    marked_symbol_.reset();
    mark_displayed_symbol();
}
void SymbolPage::mark_displayed_symbol()
{
    // A mark and no current row: choosing a definition stays an explicit selection.
    const auto displayed = current() ? displayed_base_symbol_ : std::nullopt;
    if (displayed == marked_symbol_) return;
    marked_symbol_ = displayed;
    QListWidgetItem* found = nullptr;
    for (int row = 0; row < symbols_->count(); ++row) {
        auto* item = symbols_->item(row);
        const auto symbol = item->data(Qt::UserRole);
        const bool mark = displayed && symbol.isValid() && symbol.toULongLong() == *displayed;
        if (item->data(SymbolListDelegate::displayed_role).toBool() != mark) item->setData(SymbolListDelegate::displayed_role, mark);
        if (mark) found = item;
    }
    // Only a newly shown symbol brings its row into view. A refresh of the same one leaves the list where it is.
    const auto identity = found ? found->data(SymbolListDelegate::identity_role).toString() : QString{};
    if (found && identity != list_scrolled_to_) symbols_->scrollToItem(found);
    if (found) list_scrolled_to_ = identity;
}
bool SymbolPage::eventFilter(QObject* watched, QEvent* event)
{
    if (watched == details_dock_ && event->type() == QEvent::Close) { details_action_->setChecked(false); return false; }
    return QWidget::eventFilter(watched, event);
}
void SymbolPage::show_row_menu(const QPoint& position)
{
    const auto selected=selected_names();QString label="Apply name in the mapping";
    if(!selected.empty() && name_proposals_ && capture_.image) {
        const auto& row=name_proposals_->rows[selected.front()];
        const auto address=QString("%1").arg(std::uint64_t(capture_.image->image_base())+row.rva,8,16,QLatin1Char('0')).toUpper();
        label+=": "+address+" is "+text(row.proposed);
    }
    auto* apply=apply_names_row_;apply->setText(label);apply->setEnabled(mapping_editable() && !selected.empty());
    if(property("workspacePage").toBool())apply->setToolTip(apply->isEnabled()?QString{}:QString("There are no names to apply for this row."));
    QList<QAction*> entries{apply};
    entries.append(copy_mapping_name_);
    entries.append(copy_row_); entries.append(copy_unified_); entries.append(copy_id_);
    copy_bytes_->setEnabled(result_ && view_->can_copy_row()); copy_address_->setEnabled(copy_bytes_->isEnabled());
    entries.append(copy_bytes_); entries.append(copy_address_);
    if (copy_field_name_->isEnabled()) { entries.append(copy_field_name_); entries.append(copy_field_address_); }
    if (auto* inspect = view_->call_target_action()) entries.append(inspect);
    entries.append(row_separator_);
    entries.append(visit_);
    entries.append(open_source_);
    if (visit_operand_->isVisible()) entries.append(visit_operand_);
    // Renaming the original symbol is about the whole page, so it is in the Mapping menu only.
    for (auto* action : {accept_, rebind_, weak_separator_, weak_repair_, ordinary_repair_, weak_end_separator_, mask_})
        entries.append(action);
    if(property("workspacePage").toBool()){
        const std::array<std::pair<QAction*,const char*>,7> reasons{{{accept_,"This row has no rejected relocation to restore."},{rebind_,"Choose an accepted relocation that is not weak in this row."},{weak_repair_,"Your object has no weak relocation on this row."},{ordinary_repair_,"This row has no accepted relocation."},{mask_,"Choose a current compared byte range before creating a mask."},{copy_field_name_,"This row has no named field target."},{copy_field_address_,"This row has no field target address."}}};
        // An available entry shows what it does; one that is not says why.
        for(const auto& [action,reason]:reasons){action->setToolTip(action->isEnabled()?action->statusTip():QString::fromLatin1(reason));}
    }
    chrome_->popup("diffRows",entries,view_->global_point(position));
}



void SymbolPage::open_source()
{
    if (!build_panel_) return;
    QString problem;
    const auto file = build_panel_->source_file(&problem);
    if (file) problem = open_source_file(*file);
    if (!problem.isEmpty()) { statusBar()->showMessage(problem, 6000); return; }
    const auto name = source_location(*file, 0);
    const auto line = view_->selected_source_line();
    statusBar()->showMessage(line ? QString("Opened %1. The object's line records give line %2 for the selected row.").arg(name).arg(*line)
                             : view_->selected_original_only() ? QString("Opened %1. The selected row is only in the original, so it has no line in your object.").arg(name)
                                                               : QString("Opened %1.").arg(name), 6000);
}
bool SymbolPage::build_failure_here() const
{
    if (!build_failed_) return false;
    if (!build_failure_unit_) return true;
    // By the unit's stable ID: a mapping change can give another unit the same object path.
    return build_panel_ && build_panel_->open_unit() == build_failure_unit_;
}
bool SymbolPage::shows_build_error() const { return build_failure_here() && build_error_found_; }
void SymbolPage::open_build_error()
{
    if (!build_error_file_) return;
    const auto problem = open_source_file(*build_error_file_);
    statusBar()->showMessage(!problem.isEmpty() ? problem
                             : build_error_line_ ? QString("Opened %1. The error is on line %2.").arg(source_location(*build_error_file_, 0)).arg(build_error_line_)
                                                 : QString("Opened %1.").arg(source_location(*build_error_file_, 0)), 6000);
}
void SymbolPage::copy_identifiers()
{
    if (!capture_.input) return;
    QStringList lines{"Original: " + text(selector_)};
    if (!capture_.input->native_emission.empty()) lines.push_back("Emission: " + text(capture_.input->native_emission));
    if (!capture_.input->native_unit.empty()) lines.push_back("Object: " + text(capture_.input->native_unit));
    QApplication::clipboard()->setText(lines.join('\n'));
    statusBar()->showMessage("Copied the comparison's stable IDs.", 3000);
}
void SymbolPage::update_data_summary()
{
    view_->present_data(view_frame(),statistics_->text(),record_scope_status_->text(),record_scope_status_->toolTip(),view_note_);
}
void SymbolPage::report_problem(const QString& message)
{
    explain_->setPlainText(message);
    details_action_->setChecked(true);
}
void SymbolPage::update_chrome()
{
    const bool active = current();
    FunctionDiffPresentation presentation;
    presentation.active=active;presentation.raw_names=raw_names_->isChecked();
    presentation.original_only=one_side_==OneSide::OriginalOnly;presentation.rebuilt_only=one_side_==OneSide::RebuiltOnly;
    presentation.file=object_label();presentation.path=display_path(path_);presentation.module=module_name();presentation.status=status_->text();
    presentation.score_change=score_change_;presentation.build_failed=build_failure_here();presentation.build_active=build_active_;
    presentation.object_unchanged=object_unchanged_;presentation.object_changed=object_changed_&&object_problem_.isEmpty();presentation.loading=loading_;
    presentation.stale=status_out_of_date_ && (result_ || previous_workspace_scores_);
    if(const auto* member=capture_.replicated.get()) {
        presentation.has_replica=true;presentation.replica_recorded=member->recorded;
        presentation.replica_copies=member->copies;presentation.replica_name=text(member->linkage_name);
    }
    view_->present(view_frame(),presentation);
    if (active && !project_row_ && !package_source() && !path_.isEmpty() && capture_.input)
        emit directSymbolPresented(path_, text(capture_.input->name), base_is_archive_);
    const auto file=object_label();
    const bool rebuilt_only=one_side_==OneSide::RebuiltOnly;
    const auto* scored=result_&&one_side_==OneSide::None?&diff::scored_result(*result_):nullptr;
    const bool previous_build=build_failure_here()&&!build_active_;
    // The diff on the page is of an object that is missing or cannot be read now.
    const bool earlier=!object_problem_.isEmpty()&&result_;
    build_chip_->setVisible(build_active_);
    build_chip_->setText(output_reads().waiting_for_outside_compile() ? QStringLiteral("Compile in progress") : QStringLiteral("Build in progress"));
    const bool mapping_source = view_->source() == static_cast<int>(DiffTargetSource::Applied);
    // While the comparison is current, the status line says it already.
    unsaved_chip_->setVisible(mapping_source && session_.info().dirty && !active);
    bool custom = false;
    if (have_preferences_ && !package_source()) {
        const auto& p = preferences_configuration_.preferences();
        custom = names_->isChecked() != p.name || addresses_->isChecked() != p.mapped_address || values_->isChecked() != p.data_value
            || addends_->isChecked() != p.addend || storage_->isChecked() != p.storage || types_->isChecked() != p.type
            || externs_->isChecked() != p.relax_externals
            || padding_policy_->currentData().toInt() != static_cast<int>(diff::parse_padding_policy(p.padding));
    }
    criteria_chip_->setVisible(custom);
    const auto masks = active && scored ? mask_summary(*scored, mask_binding_.get()) : QString{};
    const bool masks_ignored = ignore_masks_->isChecked() && ignore_masks_->isEnabled();
    masks_chip_->setText(masks_ignored ? "masks ignored" : "masks on");
    masks_chip_->setToolTip(masks_ignored ? "Masks are ignored in this window. Saved masks are unchanged." : masks.mid(3));
    masks_chip_->setVisible(masks_ignored || !masks.isEmpty());
    // Work in progress must not move the table on each selection.
    const auto message = status_->text();
    QStringList mask_warnings;
    if (active && mask_binding_)
        for (const auto& warning : mask_binding_->warnings) mask_warnings.push_back(text(warning));
    const bool failed = failure_ != Failure::None;
    const bool needs_object = !package_source() && !base_ && path_.isEmpty();
    const bool watch_failed = object_watch_ && !object_watch_->problem().isEmpty();
    const bool unit_needs_folder = !unit_open_problem_.isEmpty() &&
                                   session_.info().diff_configuration.rebuilt_root().empty();
    // A quick comparison of the function alone says so until the object's comparison replaces it.
    const bool provisional = active && provisional_shown_ && failure_ == Failure::None;
    const bool show_banner = unit_needs_folder || watch_failed || !mask_warnings.isEmpty() || needs_object || provisional ||
                             previous_build || (!active && !rebuilt_only && !message.isEmpty() && !status_working_);
    auto said = needs_object && status_working_
                    ? QStringLiteral("Choose the object built from this code.") : message;
    bool missing_rebuilt = false;
    if (failed) {
        if (failure_ == Failure::ObjectRead && !path_.isEmpty())
        {
            missing_rebuilt = !network_path(path_) && !QFileInfo::exists(path_);
            said = !missing_rebuilt
                       ? QString("Can't read %1: %2").arg(display_path(path_), said)
                       : QString("%1 is not in %2. Build it (F7) or check the objects folder")
                             .arg(QFileInfo(path_).fileName(), display_path(QFileInfo(path_).path()));
        }
    }
    banner_->set_error(failed || previous_build);
    const bool cancelled = previous_build && build_panel_ && build_panel_->cancelled();
    const auto build_end = cancelled ? QStringLiteral("The build was cancelled") : QStringLiteral("The build failed");
    auto banner_message = earlier && previous_build
            ? (object_missing_
                   ? QString("%1 and %2 is missing. This diff is from before the build").arg(build_end, file)
                   : QString("%1. This diff is from before the build").arg(build_end))
        : active && previous_build ? build_end + ". This comparison still uses the object from before it"
        : earlier && compared_at_.isValid() && !build_active_ ? said + QString("\nThis diff is the comparison from %1").arg(compared_at_.toString("HH:mm:ss"))
        : provisional ? QString("Provisional: this function compared alone at %1. Comparing the whole object…")
                            .arg(compared_at_.toString("HH:mm:ss"))
        : said;
    const auto add_line = [&](const QString& line) {
        banner_message += (banner_message.isEmpty() ? QString{} : banner_message.back().isPunct() ? QString("\n") : QString(".\n")) + line;
    };
    if (const auto note = earlier ? object_note() : QString{}; !note.isEmpty()) add_line(note);
    // The first error is what to fix, so it comes right after the build's sentence.
    const bool shows_error = previous_build && !cancelled && !build_error_text_.isEmpty();
    if (shows_error) add_line(elide_middle(build_error_text_, ui::banner_error_characters));
    banner_->setToolTip(shows_error && build_error_text_.size() > ui::banner_error_characters ? build_error_text_.toHtmlEscaped() : QString{});
    if (!mask_warnings.isEmpty()) {
        if (failed || previous_build || needs_object) banner_message += '\n' + mask_warnings.join('\n');
        else banner_message = mask_warnings.join('\n');
    }
    if (watch_failed) {
        if (!show_banner || (status_working_ && !failed && !needs_object && !previous_build && mask_warnings.isEmpty()))
            banner_message.clear();
        if (!banner_message.isEmpty()) banner_message += '\n';
        banner_message += object_watch_->problem();
    }
    if (unit_needs_folder)
    {
        if (!failed && !watch_failed && mask_warnings.isEmpty() && !previous_build)
            banner_message.clear();
        if (!banner_message.isEmpty())
            banner_message += '\n';
        banner_message += unit_open_problem_;
    }
    banner_->set_message(banner_message);
    banner_->setVisible(show_banner);
    banner_settings_->setVisible(show_banner && !previous_build && (unit_needs_folder || settings_hint_ || missing_rebuilt));
    if (failed != failure_shown_) {
        failure_shown_ = failed;
        view_->set_empty_message( failed ? "See the message above" : "Nothing to compare yet");
        set_empty_text(*symbols_, failed ? "No symbols to list" : "Choose your object to list its symbols");
    }
    banner_output_->setVisible(previous_build || build_active_);
    banner_elsewhere_->setText(QString("Open in %1").arg(elide_middle(elsewhere_path_, ui::menu_name_characters)));
    banner_elsewhere_->setVisible(earlier && !elsewhere_path_.isEmpty());
    banner_copy_log_->setVisible(previous_build);
    banner_open_error_->setVisible(previous_build && build_error_file_.has_value());
    // A replicated policy that can't be prepared at all refuses every comparison. One that is out of date is only not applied:
    // the chip says so, with why.
    banner_replicated_->setVisible(failure_ == Failure::Replicated);
    const bool needs_input = !package_source() && (!base_ || !base_problem_.isEmpty());
    banner_object_->setVisible(needs_input); banner_library_->setVisible(needs_input);
    banner_member_->setVisible(base_is_archive_ && archive_ && !archive_member_);
    banner_unit_->setVisible(!previous_build && !earlier &&
        (!mask_warnings.isEmpty() || (!active && !rebuilt_only && !needs_input && !package_source() && !build_active_ && !reads_suspended_)));
    // Proof that a rebuild landed: when the object was written, and what that did to this symbol's score.
    QString built;
    if (!package_source() && !path_.isEmpty() && base_built_.isValid())
        built = file + (previous_build ? " from the previous build, " : object_unchanged_ ? " unchanged by the build, written " : " built ") + base_built_.toString(base_built_.date() == QDate::currentDate() ? "HH:mm:ss" : "d MMM HH:mm") + " · ";
    status_summary_->setText(active ? built + comparison_summary_ + (view_->rendered_result() ? row_coverage(*view_->rendered_result()) : QString{}) : show_banner ? built.chopped(built.isEmpty() ? 0 : 3) : message);
    status_summary_->setToolTip(status_->text());
    mark_displayed_symbol();
    const auto row = view_->selection().row();
    row_position_->setText(row_position_text(view_->difference_rows(), row, view_->row_count()));
    row_position_->setVisible(!row_position_->text().isEmpty());
    update_data_summary();
    undo_->setEnabled(session_.info().can_undo && !session_.busy());
    redo_->setEnabled(session_.info().can_redo && !session_.busy());
    copy_row_->setEnabled(result_ && view_->row_count() > 0);
    copy_id_->setEnabled(capture_.input != nullptr && !rebuilt_only);
    copy_bytes_->setEnabled(result_ && view_->can_copy_row());
    copy_address_->setEnabled(copy_bytes_->isEnabled());
    open_source_->setEnabled(build_panel_ && build_panel_->source_file());
    if (const bool reported = reports_build_failure(); std::exchange(build_reported_, reported) != reported)
        emit buildReportChanged();
}
SymbolPage::~SymbolPage()
{
    output_reader_draining_ = true;scores_stop_.request_stop();
    disconnect(&session_, nullptr, this, nullptr);
    disconnect(qApp, nullptr, this, nullptr);
    for (auto* menu : chrome_->menus()) disconnect(menu, nullptr, this, nullptr);
    disconnect(&output_reads(), nullptr, this, nullptr);
    delete declaration_dialog_.data();
    delete ordinary_dialog_.data();
    delete weak_removal_dialog_.data();
    delete unit_weak_dialog_.data();
    delete build_panel_;
    build_panel_ = nullptr;
    view_->shutdown();
    session_.release_diff_target();
    name_runner_.reset();
    provisional_runner_.reset();
    catalog_runner_.reset();
    package_runner_.reset();
    base_runner_.reset();
    runner_.reset();
    output_reads().remove_reader(this);
}

void SymbolPage::set_status(const QString& text, bool out_of_date, Failure kind, bool working)
{
    settings_hint_ = false;
    status_out_of_date_ = out_of_date;
    status_working_ = working;
    failure_ = kind;
    // For a test or a script, which must not read it from the words.
    status_->setProperty("outOfDate", out_of_date);
    status_->setText(text);
}
void SymbolPage::set_status(const QString& text)
{
    set_status(text, status_out_of_date_);
}
void SymbolPage::set_working_status(const QString& text)
{
    set_status(text, status_out_of_date_, Failure::None, true);
}
void SymbolPage::show_failure(const QString& reason, Failure kind)
{
    // A diff of the function before a step does not stay under a failure of the new one.
    drop_held_rows();
    if (kind == Failure::ObjectRead) {
        base_problem_ = reason;
        base_failure_ = kind;
        base_problem_out_of_date_ = true;
    }
    set_status(reason, true, kind);
    emit comparisonShown();
}
void SymbolPage::show_failure(std::exception_ptr error, Failure kind)
{
    try {
        std::rethrow_exception(error);
    } catch (const diff::CoffInputError& problem) {
        show_failure(text(problem.detail()), kind);
    } catch (const diff::ReplicatedDiffUnavailable& problem) {
        show_failure(text(problem.detail()), Failure::Replicated);
    } catch (const std::exception& problem) {
        show_failure(text(problem.what()), kind);
    }
}
void SymbolPage::build_active_changed(bool active)
{
    build_active_ = active;
    if (active) {
        build_failed_ = false; object_unchanged_ = false; build_finished_ = false;
        ++base_request_; ++package_request_; ++catalog_request_; ++request_; ++object_scores_request_; object_scores_key_.clear();
        base_runner_->cancel(); package_runner_->cancel(); catalog_runner_->cancel(); runner_->cancel(); object_score_runner_->cancel();
        view_->cancel(); session_.cancel_diff_target(); loading_ = false; package_loading_ = false;
        set_status(output_reads().waiting_for_outside_compile() ? output_reads().wait_text() + " This still shows the object from before it."
                                                                      : QStringLiteral("Building. This still shows the object from before the build."));
        actions();
        return;
    }
    // Nothing watched the object during the build. One the build deleted is not the object compared here.
    if (project_row_ && !network_path(path_) && !QFileInfo::exists(path_)) object_changed_ = true;
    if (!reads_suspended_) reload_inputs();
    else { refresh_on_focus_ = true; set_status("The build ended. This refreshes when you come back to diffzilla.", true); actions(); }
}

bool SymbolPage::package_source() const
{
    return view_->source() == static_cast<int>(DiffTargetSource::Package);
}
QString SymbolPage::object_problem_label() const
{
    return object_problem_.isEmpty() || !result_ ? QString{} : object_missing_ ? QString("missing") : QString("unreadable");
}
QString SymbolPage::object_note() const
{
    if (!elsewhere_path_.isEmpty())
        return QString("This function is in %1 now.").arg(elsewhere_path_);
    if (const auto symbol = project_row_basis_ ? utf8(project_row_basis_->facts["symbol_id"].toString()) : std::string{};
        !symbol.empty())
        if (const auto frame = context_->project_scores()->frame(); frame && frame->capture.epoch == project_row_basis_->frame->capture.epoch &&
            std::ranges::none_of(frame->capture.revision.symbols(), [&](const auto& mapped) { return mapped.id == symbol; }))
            return QStringLiteral("The mapping no longer has this symbol.");
    return {};
}
void SymbolPage::set_function_elsewhere(const QString& path, std::function<void()> open)
{
    open_elsewhere_ = std::move(open);
    if (std::exchange(elsewhere_path_, path) != path) update_chrome();
}
void SymbolPage::set_objects_folder_problem(const QString& problem)
{
    if (std::exchange(folder_problem_, problem) == problem || !project_row_) return;
    refresh_project_row();
}
void SymbolPage::show_object_problem(const QString& problem, bool missing)
{
    object_problem_ = problem;
    object_missing_ = missing;
    set_status(object_problem_, true);
    actions();
}
void SymbolPage::source_changed()
{
    remember_pair_after_compare_ = false;
    object_problem_.clear(); object_missing_ = false;
    project_row_.reset();
    update_add_to_module();
    const bool next = package_source();
    // What a build did to the last score says nothing about the score from another source.
    score_change_.clear(); compared_symbol_.clear();
    if (next != package_mode_) {
        if (!pdb_override_) {
            ++base_request_;
            base_runner_->cancel();
            loading_ = false;
            pdb_failed_ = false;
            base_problem_.clear();
            pdb_default_refresh_ = !next;
            if (next) {
                pdb_path_.clear();
                captured_pdb_path_.clear();
                if (base_)
                    base_ = std::make_shared<const diff::Object>(diff::without_type_server(*base_));
            }
        }
        if (next) {
            { const QSignalBlocker blocked(padding_policy_); padding_policy_->setCurrentIndex(0); }
            mapping_selector_ = selector_; mapping_module_ = module_; mapping_selector_is_id_ = selector_is_id_;
            selector_ = package_selector_; selector_is_id_ = !selector_.empty(); module_.clear();
            for (auto [box, checked] : {std::pair{names_, true}, {addresses_, false}, {values_, false},
                {addends_, true}, {storage_, true}, {types_, true}, {externs_, true}}) {
                const QSignalBlocker blocked(box); box->setChecked(checked);
            }
            if (!explicit_base_) {
                // A pending project-configured read must not supply a package's base.
                ++base_request_; base_runner_->cancel(); view_->cancel(); loading_ = false;
                path_.clear(); file_->clear(); base_.reset();archive_.reset();archive_member_.reset();member_selector_.clear();base_is_archive_=false;update_member_label();
            }
        } else {
            package_selector_ = selector_; selector_ = mapping_selector_; module_ = mapping_module_;
            selector_is_id_ = mapping_selector_is_id_;
        }
        package_mode_ = next; base_symbol_.reset();
    }
    ++request_; runner_->cancel(); view_->cancel();
    if (next) session_.release_diff_target(); else session_.cancel_diff_target();
    have_preferences_ = false;
    package_controls_->setVisible(next); package_filter_->setVisible(next); package_symbols_->setVisible(next);
    if (!next) package_matches_->hide();
    sidebar_tabs_->setCurrentIndex(0); sidebar_tabs_->setVisible(!next);
    mapping_unit_controls_->setVisible(!next);
    follow_->setEnabled(!next); target_->setText(text(selector_));
    view_->set_original_title(next ? "Original (export package)" : view_->source() == 1 ? "Original (saved mapping)" : "Original (applied mapping)");
    if (next)
        set_status("Choose an export package and the object in it. The package is read-only.");
    else
        set_working_status("Reading the mapping…");
    if (next) fill_package_symbols();
    refresh(); actions();
}
void SymbolPage::reload_inputs(bool by_hand)
{
    if (!by_hand && !automatic_reads_visible()) {
        refresh_on_focus_ |= bool(project_row_) || !selector_.empty() || package_source();
        actions();
        return;
    }
    if (project_row_) { refresh_project_row(true, by_hand); return; }
    if (reads_suspended_ || build_active_) return;
    if(member_dialog_&&member_dialog_->isVisible()){deferred_archive_refresh_=true;return;}
    pdb_failed_=false;base_problem_.clear();
    if (!package_source() && !explicit_base_) {
        // Resolve the current source's configuration before touching an output.
        base_.reset(); refresh(); return;
    }
    if (package_source() && !package_path_.isEmpty()) load_package();
    load_base();
}
void SymbolPage::open_package(const QString& path)
{
    remember_pair_after_compare_ = false;
    project_row_.reset();
    view_->set_source(static_cast<int>(DiffTargetSource::Package));
    if (path != package_path_) {
        selector_.clear(); selector_is_id_ = false; target_->clear();
        const QSignalBlocker blocked(package_unit_); package_unit_->clear();
    }
    package_path_ = path; package_file_->setText(path); load_package();
}
void SymbolPage::load_package()
{
    if (reads_suspended_ || build_active_) { actions(); return; }
    if (package_path_.isEmpty()) return;
    ++request_; runner_->cancel(); view_->cancel(); ++catalog_request_; catalog_runner_->cancel();
    const auto request = ++package_request_;
    package_loading_ = true; package_.reset();
    { const QSignalBlocker blocked(package_symbols_); package_symbols_->clear(); }
    auto value = std::make_shared<std::optional<diff::Package>>();
    const auto path = native_path(package_path_);
    QPointer<SymbolPage> self(this);
    set_working_status("Loading the export package…"); actions();
    package_runner_->submit([path, value](std::stop_token stop) {
        NativeTaskControl control; control.stop_token = stop;
        value->emplace(diff::load_package(path, {}, &control));
    }, [self, request, value](std::exception_ptr error, auto) {
        if (!self || request != self->package_request_) return;
        self->package_loading_ = false;
        if (error) {
            try { std::rethrow_exception(error); } catch (const std::exception& e) {
                auto reason = QString::fromUtf8(e.what());
                // A build folder is the likely mistake. The command line states only the fact; this window adds the way back.
                if (reason.endsWith(QStringLiteral(" is not an export package: it has no export.toml.")))
                    reason += QStringLiteral(" To compare your objects, choose Applied mapping in the list "
                                             "beside Original, then set the objects folder in "
                                             "Settings and press Apply.");
                if (self->package_source()) self->show_failure(reason);
            }
            self->actions(); return;
        }
        self->package_ = std::make_shared<const diff::Package>(**value);
        self->package_file_->setToolTip("Export ID: " + text(self->package_->identity().export_id));
        {
            const auto unit = self->package_unit_->currentText();
            const QSignalBlocker blocked(self->package_unit_); self->package_unit_->clear();
            for (const auto& entry : self->package_->units()) {
                if (self->package_unit_->count() == 256) break;
                self->package_unit_->addItem(text(entry.id));
                self->package_unit_->setItemData(self->package_unit_->count() - 1,
                    (text(entry.name + " · " + entry.status) + QString(" · %1 errors · %2 warnings").arg(entry.errors).arg(entry.warnings)).toHtmlEscaped(), Qt::ToolTipRole);
            }
            if (!unit.isEmpty()) self->package_unit_->setEditText(unit);
        }
        if (self->package_source()) { self->fill_package_symbols(); self->refresh(); }
    });
}
void SymbolPage::fill_package_symbols()
{
    if (reads_suspended_ || build_active_) { actions(); return; }
    if (!package_source() || !package_ || package_loading_) return;
    const auto package = package_;
    const auto unit = utf8(package_unit_->currentText()), query = utf8(package_filter_->text());
    const auto request = ++catalog_request_;
    auto entries = std::make_shared<std::vector<std::pair<std::string, std::string>>>();
    auto matches = std::make_shared<std::size_t>(0);
    { const QSignalBlocker blocked(package_symbols_); package_symbols_->clear(); }
    package_matches_->hide();
    QPointer<SymbolPage> self(this);
    catalog_runner_->submit([package, unit, query, entries, matches](std::stop_token stop) {
        NativeTaskControl control; control.stop_token = stop;
        const auto& object = package->object(unit);
        for (const auto& symbol : package->symbols()) {
            diffzilla::detail::task_checkpoint(&control);
            if (symbol.unit != unit || !symbol.rva || symbol.name.find(query) == symbol.name.npos) continue;
            const auto& raw = object.symbols()[symbol.object_index];
            if ((!raw.section && raw.location != diff::Location::Common) || raw.section_symbol || raw.marker()
                || (raw.section && object.sections()[*raw.section].storage == diff::Storage::Metadata)) continue;
            // The list shows the first 256; the rest are counted so the list can say how many it leaves out.
            if (++*matches <= 256) entries->emplace_back(symbol.id, symbol.name);
        }
    }, [self, package, unit, query, request, entries, matches](std::exception_ptr error, auto) {
        if (!self || !self->package_source() || request != self->catalog_request_ || package != self->package_
            || unit != utf8(self->package_unit_->currentText()) || query != utf8(self->package_filter_->text())) return;
        if (error) {
            self->show_failure(error);
            self->actions(); return;
        }
        {
            const QSignalBlocker blocked(self->package_symbols_);
            for (const auto& [id, name] : *entries) {
                auto* item = new QListWidgetItem(text(name).left(512), self->package_symbols_);
                item->setData(Qt::UserRole, text(id)); item->setToolTip(text(id).left(16384).toHtmlEscaped());
                if (id == self->selector_) self->package_symbols_->setCurrentItem(item);
            }
        }
        self->package_matches_->setText(QString("Showing %1 of %2 targets. Type in the filter to narrow them.").arg(entries->size()).arg(*matches));
        self->package_matches_->setVisible(*matches > entries->size());
        if (self->selector_.empty() && !entries->empty()) {
            self->selector_ = entries->front().first; self->selector_is_id_ = true;
            self->target_->setText(text(self->selector_)); self->refresh();
        } else if (entries->empty() && self->selector_.empty()) {
            self->set_status("No original definition matches this package object and filter. Enter a symbol ID or change the filter.");
            self->actions();
        }
    });
}
void SymbolPage::refresh_package()
{
    if(pdb_failed_){set_status(base_problem_, base_problem_out_of_date_, base_failure_);actions();return;}
    if (reads_suspended_ || build_active_) { actions(); return; }
    if (loading_ || package_loading_ || !package_ || selector_.empty() || !base_) { actions(); return; }
    const auto request = ++request_;
    const auto package = package_;
    const auto base = base_;
    const auto unit = utf8(package_unit_->currentText()), selector = selector_;
    const auto exact = selector_is_id_; const auto selected_base = base_symbol_; auto compare_options = options();
    compare_options.toolchain = package->identity().compiler;
    auto input = std::make_shared<DiffTargetCapture>(); input->source = DiffTargetSource::Package;
    auto selected_id = std::make_shared<std::string>();
    auto result = std::make_shared<std::shared_ptr<const diff::Result>>();
    auto rhs = std::make_shared<std::shared_ptr<const diff::SymbolInput>>();
    auto records=std::make_shared<std::shared_ptr<const diff::DataRecordComparison>>();
    QPointer<SymbolPage> self(this);
    set_working_status("Comparing the export package…"); actions();
    runner_->submit([package, base, unit, selector, exact, selected_base, compare_options, input, selected_id, result, rhs,records](std::stop_token stop) {
        NativeTaskControl control; control.stop_token = stop;
        const auto& symbol = package->select(unit, selector, exact, &control); *selected_id = symbol.id;
        const auto& compiler = package->identity().compiler;
        const auto object = diff::object_for(*base,compiler,&control);
        const auto pair = selected_base ? diff::SymbolPair{*selected_base,diff::PairingRule::Explicit}
            : package->select_base_pair(symbol,object,{},&control);
        auto value = package->read_base(symbol,object,pair.index,&control);
        auto target = package->input(symbol, &control);
        package->apply_compiler_rules(symbol,target,value,object,pair.index,nullptr,&control);
        input->input = std::make_shared<const diff::SymbolInput>(std::move(target));
        value.pairing_rule = pair.rule;
        value.annotations.push_back("Pairing rule: " + std::string(diff::pairing_rule_label(pair.rule)));
        *rhs = std::make_shared<const diff::SymbolInput>(std::move(value));
        const auto scopes=diff::DataRecordPair::capture(*input->input,**rhs,compiler,&control);
        if(scopes){
            auto model=std::make_shared<const diff::DataRecordComparison>(diff::compare_data_record_pair(*scopes,compare_options,&control));
            if(compare_options.analyze_data_padding&&scopes->record_view_available()){
                input->input=std::make_shared<const diff::SymbolInput>(scopes->target().record_input(&control));
                *rhs=std::make_shared<const diff::SymbolInput>(scopes->base().record_input(&control));
                *result=std::shared_ptr<const diff::Result>(model,&model->record);
            }else *result=std::shared_ptr<const diff::Result>(model,&model->allocation);
            *records=std::move(model);
        }else *result = std::make_shared<const diff::Result>(diff::compare(*input->input, **rhs, compare_options, &control));
    }, [self, package, unit, request, input, selected_id, result, rhs, compare_options,records](std::exception_ptr error, auto) {
        if (!self || !self->package_source() || request != self->request_ || package != self->package_
            || unit != utf8(self->package_unit_->currentText())) return;
        if (error) {
            self->show_failure(error);
            self->actions(); return;
        }
        self->capture_ = std::move(*input); self->result_ = *result; self->base_input_ = *rhs; self->mask_binding_.reset();
        // No build wrote the package, so a note about one does not belong beside its score.
        self->score_change_.clear();
        self->record_comparison_=*records; self->record_selected_=compare_options.analyze_data_padding&&*records&&(*records)->inputs.record_view_available();
        self->displayed_full_allocation_ = !compare_options.analyze_data_padding;
        self->selector_ = *selected_id; self->selector_is_id_ = true; self->target_->setText(text(*selected_id));
        self->name_proposals_.reset(); self->displayed_package_ = package; self->displayed_request_ = request; self->view_->reset_selection(); self->install_comparison_rows();
        const auto& r = diff::scored_result(*self->result_);
        self->comparison_summary_ = "package " + text(package->identity().export_id).left(12) + (r.established_causes ? QString(" · %1 mapping causes").arg(r.established_causes) : QString{}) + padding_summary(*self->result_);
        self->comparison_status_ = text(self->capture_.input->name).left(256) + " ↔ " + text(self->base_input_->name).left(256)
            + " · package " + text(package->identity().export_id).left(12) + " · object " + text(unit).left(96)
            + QString(" · %1 strict · %2 code-only · %3 mapping causes%4%5%6")
                .arg(content_score(*self->result_)).arg(content_score(*self->result_,true)).arg(r.established_causes)
                .arg(r.bytes_match_size_unknown ? " · bytes match (size unknown)" : r.extent_confirmed ? "" : " · size unconfirmed").arg(r.complete ? "" : " · comparison unfinished")
                .arg(r.placement_matches ? "" : " · section differs") + padding_summary(*self->result_);
        self->update_comparison_status();
        QStringList explanation{"Read-only package. Original fields come from checked package metadata. The source image bytes have not been checked separately here.",
            "Export ID: " + text(package->identity().export_id), "Your object SHA-256: " + text(self->base_->sha256()),
            "Repair/default/pair actions are disabled. Shared Save/Undo/Redo still affect the current project draft."};
        for (const auto& diagnostic : r.diagnostics) explanation.push_back(symbol_detail_text(diagnostic));
        for (const auto& annotation : r.annotations) explanation.push_back(symbol_detail_text(annotation));
        self->status_->setToolTip(pairing_rule_tip(*self->base_input_));
        self->explain_->setPlainText(explanation.join('\n')); self->actions(); self->update_data_view();
    });
}
bool SymbolPage::navigation_available() const
{
    if (!navigate_) return false;
    if (!session_.info().has_image || session_.busy()) return false;
    if (!package_source()) return true;
    return displayed_package_ && session_.info().image_base == displayed_package_->identity().image_base
        && session_.info().image_sha256 == text(displayed_package_->identity().image_sha256);
}
diff::CompareOptions SymbolPage::options() const
{
    diff::CompareOptions value;
    value.criteria.name = names_->isChecked(); value.criteria.mapped_address = addresses_->isChecked();
    value.criteria.addend = addends_->isChecked(); value.criteria.storage = storage_->isChecked();
    value.criteria.type = types_->isChecked(); value.criteria.relax_externals = externs_->isChecked();
    value.criteria.data_value = values_->isChecked();
    value.padding=static_cast<diff::PaddingPolicy>(padding_policy_->currentData().toInt());
    value.analyze_data_padding = view_->automatic_scope();
    return value;
}
void SymbolPage::follow_symbol(const StableId& id, const StableId& module, bool explicitly_selected)
{
    if (package_source() || (!explicitly_selected && !follow_->isChecked()) || id.empty()) return;
    remember_pair_after_compare_ = false;
    if (const auto frame = project_row_?context_->project_scores()->frame_for_row(*project_row_):context_->project_scores()->frame(); frame && frame->capture.generation == session_.info().generation) {
        for (const auto& value : frame->symbols) {
            const auto facts = value.toObject();
            const auto selection = facts["emission_id"].isString() ? facts["emission_id"].toString() : facts["symbol_id"].toString();
            if (selection == text(id) && facts["comdat_representative"].toBool(true)) {
                compare_project_row(context_->project_scores()->row(frame,facts)); return;
            }
        }
    }
    (void)module; // A mapper preference is not an explicit diff-unit filter.
    remember_pair_after_compare_ = false;
    project_row_.reset();
    selector_ = id; selector_is_id_ = true; module_.clear(); base_symbol_.reset(); target_->setText(text(id));
    update_add_to_module(); refresh();
}
void SymbolPage::compare_with(const QString& path, const StableId& symbol)
{
    if (package_source()) view_->set_source(static_cast<int>(DiffTargetSource::Applied));
    selector_ = symbol; selector_is_id_ = true; module_.clear(); base_symbol_.reset(); target_->setText(text(symbol));
    open_base(path);
}
void SymbolPage::open_base(const QString& path)
{
    unit_open_problem_.clear();
    if (property("workspacePage").toBool() && !package_source() && (project_row_ || selector_.empty())) {
        if (project_row_ && !project_row_->facts["member_identity"].isString() &&
            native_path(project_row_->path).lexically_normal() == native_path(path).lexically_normal()) {
            refresh_project_row();
            return;
        }
        emit workspaceInputRequested(path, false);
        return;
    }
    remember_pair_after_compare_ = false;
    project_row_.reset();
    if(member_dialog_)member_dialog_->reject();pending_member_prompt_=false;deferred_archive_refresh_=false;
    pdb_failed_=false;explicit_base_=true;base_is_archive_=false;path_=path;file_->setText(path);opened_unit_.clear();
    member_selector_.clear();archive_.reset();archive_member_.reset();base_.reset();base_problem_.clear();
    ++request_;runner_->cancel();view_->cancel();update_member_label();load_base();
}
void SymbolPage::open_archive(const QString& path)
{
    if (property("workspacePage").toBool() && !package_source() && (project_row_ || selector_.empty())) {
        emit workspaceInputRequested(path, true);
        return;
    }
    remember_pair_after_compare_ = false;
    project_row_.reset();
    if(member_dialog_)member_dialog_->reject();pending_member_prompt_=true;deferred_archive_refresh_=false;
    pdb_failed_=false;explicit_base_=true;base_is_archive_=true;path_=path;file_->setText(path);opened_unit_.clear();
    member_selector_.clear();archive_.reset();archive_member_.reset();base_.reset();base_problem_.clear();
    ++request_;runner_->cancel();view_->cancel();update_member_label();load_base(true);
}
void SymbolPage::open_type_pdb(const QString& path)
{
    remember_pair_after_compare_ = false;
    project_row_.reset();
    pdb_override_ = true;
    pdb_default_refresh_ = false;
    apply_type_pdb(path);
}
void SymbolPage::find_type_pdb()
{
    remember_pair_after_compare_ = false;
    project_row_.reset();
    if (!base_ || build_active_ || reads_suspended_ || loading_)
        return;
    auto candidates = diff::type_server_candidates(diff::without_type_server(*base_), native_path(path_));
    struct Search { QString selected; QStringList missing; };
    const auto result = std::make_shared<Search>();
    const auto search = [candidates, result](std::stop_token stop) {
        for (const auto& candidate : candidates) {
            if (stop.stop_requested())
                return;
            detail::note_path_probe(candidate);
            const auto path = QString::fromStdU16String(candidate.u16string());
            std::error_code error;
            if (std::filesystem::is_regular_file(candidate, error)) {
                result->selected = path;
                return;
            }
            result->missing << display_path(path);
        }
    };
    QPointer<SymbolPage> self(this);
    const auto original = base_;
    const auto finish = [self, original, result](std::exception_ptr error, auto) {
        if (!self || self->base_ != original)
            return;
        if (error) {
            try { std::rethrow_exception(error); }
            catch (const std::exception& failure) { self->show_failure(text(failure.what())); }
        } else if (!result->selected.isEmpty()) {
            self->open_type_pdb(result->selected);
            return;
        } else {
            self->set_status(result->missing.isEmpty() ? "Your object has no usable type-server PDB path."
                                   : "No PDB found at " + result->missing.join(" or ").left(4096));
        }
        self->actions();
    };
    if (std::ranges::any_of(candidates, [](const auto& path) { return network_path(QString::fromStdU16String(path.u16string())); }))
        base_runner_->submit(search, finish);
    else {
        search({});
        finish({}, 0);
    }
}
void SymbolPage::build_types()
{
    if (capture_.revision.valid() && toolchain_profile(capture_.revision.toolchain()).names == NameScheme::Watcom) {
        type_hint_->setText(QStringLiteral("Type build: this runs Visual C++ 5 or 6, and the compiler of this project is %1.")
                                .arg(QString::fromUtf8(capture_.revision.toolchain())));
        type_hint_->show();
        return;
    }
    QPointer<SymbolPage> self(this);
    QSettings settings;
    QPointer<QFileDialog> picker(new QFileDialog(this, "Choose compile_commands.json",
        settings.value("diff/lastCompileDatabase").toString(), "Compilation databases (*.json)"));
    picker->setObjectName("diffTypeBuildDatabase");
    picker->setFileMode(QFileDialog::ExistingFile);
    const auto accepted = picker->exec() == QDialog::Accepted;
    const auto database = picker && accepted ? picker->selectedFiles().value(0) : QString{};
    delete picker.data();
    if (!self || database.isEmpty()) return;
    settings.setValue("diff/lastCompileDatabase", database);
    std::optional<CompilePickerResult> selected;
    try {
        selected = choose_compile_record(native_path(database), native_path(root_), std::nullopt, this);
    } catch (const std::exception& error) {
        if (!self) return;
        type_hint_->setText(QStringLiteral("Type build: ") + QString::fromUtf8(error.what()).left(4096));
        type_hint_->show();
        return;
    }
    if (!self || !selected) return;
    bool ok = false;
    const auto profile = QInputDialog::getItem(this, "Build types", "Compiler profile of this record:",
        {"msvc6", "msvc5"}, settings.value("diff/typeBuildProfile").toString() == "msvc5" ? 1 : 0, false, &ok);
    if (!self || !ok) return;
    settings.setValue("diff/typeBuildProfile", profile);
    TypeBuildRequest request;
    request.database = native_path(database);
    request.out = native_path(root_) / ".local" / "diffzilla" / "types";
    request.coordination = native_path(build_panel_->coordination_directory());
    request.record = selected->record.index;
    request.profile = profile;
    TypeBuildDialog dialog(std::move(request), this);
    dialog.exec();
    if (!self || dialog.type_object().empty()) return;
    type_object_ = dialog.type_object();
    show_type_hint();
}

void SymbolPage::show_type_hint()
{
    if (type_object_.empty()) { type_hint_->hide(); return; }
    type_hint_->setText(base_input_ ? type_hint_text(type_object_, base_input_->name)
                                    : QStringLiteral("Type object ready; compare a symbol of your object to see its type hint."));
    type_hint_->show();
}

void SymbolPage::use_unit_type_pdb()
{
    pdb_override_ = false;
    pdb_default_refresh_ = true;
    pdb_failed_ = false;
    base_problem_.clear();
    ++base_request_;
    base_runner_->cancel();
    loading_ = false;
    ++request_;
    runner_->cancel();
    view_->cancel();
    refresh();
    actions();
}
void SymbolPage::apply_type_pdb(const QString& path)
{
    pdb_path_ = path;
    pdb_failed_ = false;
    base_problem_.clear();
    ++base_request_;
    base_runner_->cancel();
    loading_ = false;
    ++request_;
    runner_->cancel();
    view_->cancel();
    if (reads_suspended_ || build_active_) {
        base_failure_ = Failure::None;
        base_problem_ = "PDB selection will refresh when input reads resume."; base_problem_out_of_date_ = true;
        set_status(base_problem_, base_problem_out_of_date_, base_failure_);
        actions();
        return;
    }
    if (!base_) {
        if (!path_.isEmpty())
            load_base();
        else {
            set_status(path.isEmpty() ? "Choose your object."
                                            : "Choose your object for the selected PDB.");
            actions();
        }
        return;
    }
    if (path.isEmpty()) {
        base_ = std::make_shared<const diff::Object>(diff::without_type_server(*base_));
        captured_pdb_path_.clear();
        refresh();
        actions();
        return;
    }
    const auto selected = base_;
    const auto archive = archive_;
    const auto member = archive_member_;
    const auto pdb = native_path(path);
    const auto request = base_request_;
    auto result = std::make_shared<std::optional<diff::RebuiltInput>>();
    loading_ = true;
    set_working_status("Reading the selected PDB…");
    actions();
    QPointer<SymbolPage> self(this);
    base_runner_->submit(
        [selected, archive, member, pdb, result](std::stop_token stop) {
            NativeTaskControl control;
            control.stop_token = stop;
            diff::RebuiltInput input{*selected, archive ? std::optional<diff::Archive>{*archive} : std::nullopt,
                                     member};
            result->emplace(diff::capture_rebuilt_type_server(std::move(input), pdb, &control));
        },
        [self, request, result](std::exception_ptr error, auto) {
            if (!self || request != self->base_request_)
                return;
            self->loading_ = false;
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception&) {
                    self->pdb_failed_ = true;
                    self->show_failure(error, Failure::ObjectRead);
                }
                self->actions();
                if (!self->pdb_override_ && !self->package_source())
                    self->refresh();
                return;
            }
            self->base_ = std::make_shared<const diff::Object>((**result).object);
            self->base_stamp_ = self->base_stamp();
            self->captured_pdb_path_ = self->pdb_path_;
            self->pdb_failed_ = false;
            self->base_problem_.clear();
            self->refresh();
            self->actions();
        });
}
void SymbolPage::update_type_pdb_label()
{
    pdb_default_->setVisible(pdb_override_ && !package_source());
    pdb_default_->setEnabled(!build_active_ && !reads_suspended_ && !session_.busy());
    const bool named_pdb = base_ && !diff::without_type_server(*base_).debug_types().type_server.empty();
    pdb_find_->setEnabled(named_pdb && !loading_ && !build_active_ && !reads_suspended_ && !path_.isEmpty());
    pdb_find_->setToolTip(pdb_find_->isEnabled()
                              ? QString("Use the PDB path recorded in your /Zi object, or look for the same file name "
                                        "next to the object. It is used only when its signature and age match.")
                          : named_pdb ? QString("Wait for this object to finish loading before looking for its PDB.")
                          : base_     ? QString("This object lists no PDB path. Use PDB to choose one.")
                                      : QString("Choose an object with a PDB path before looking for the file."));
    pdb_clear_->setVisible(!pdb_path_.isEmpty());
    pdb_choose_->setEnabled(!build_active_ && !reads_suspended_);
    pdb_clear_->setEnabled(!pdb_path_.isEmpty() && !build_active_ && !reads_suspended_);
    if (property("workspacePage").toBool())
        pdb_clear_->setToolTip(pdb_clear_->isEnabled() ? QString{} : QString("No PDB override is selected."));
    if (!pdb_override_ && pdb_default_refresh_)
    {
        pdb_label_->setText("Finding the object's default PDB");
        pdb_label_->setToolTip("The PDB is known once the original symbol is read.");
        return;
    }
    if (pdb_path_.isEmpty())
    {
        pdb_label_->setText(base_ && base_->debug_types().source == diff::DebugTypeSource::ObjectLocal
                                ? "Using object-local CodeView types"
                                : "No external PDB selected");
        pdb_label_->setToolTip("Types change how your object's bytes are read. The original's layout is still a guess.");
        return;
    }
    const auto verified = base_ && !loading_ && !pdb_failed_ && !reads_suspended_ && !build_active_ &&
                          captured_pdb_path_ == pdb_path_ && base_problem_.isEmpty() &&
                          base_->debug_types().source == diff::DebugTypeSource::ResolvedTypeServer;
    auto name = pdb_path_.section('/', -1).section('\\', -1);
    name.replace('\n', "\\n").replace('\r', "\\r").replace('\t', "\\t");
    pdb_label_->setText(name.left(160) + (verified      ? " · matching type server"
                                          : pdb_failed_ ? " · unavailable; clear or select another PDB"
                                                        : " · waiting for inputs"));
    if (!pdb_override_)
        pdb_label_->setText(pdb_label_->text() + " · the object's default");
    auto detail = QString("<qt>") + (pdb_override_ ? "Window override PDB: " : "The object's default PDB: ") +
                  pdb_path_.toHtmlEscaped();
    if (verified)
        detail += "<br/>PDB SHA-256: " + text(base_->debug_types().type_server_sha256) +
                  "<br/>Comparison identity: " + text(base_->comparison_identity());
    pdb_label_->setToolTip(detail + "</qt>");
}
void SymbolPage::update_member_label()
{
    member_controls_->setVisible(base_is_archive_);
    if(!archive_){member_label_->setText("Library not read");member_label_->setToolTip({});return;}
    if(!archive_member_){member_label_->setText("Choose an object in the library");member_label_->setToolTip("Library SHA-256: "+text(archive_->sha256()));return;}
    const auto& member=archive_->members()[*archive_member_];
    member_label_->setText(archive_member_label(member.name)+QString(" · header 0x%1").arg(member.header_offset,0,16));
    member_label_->setToolTip("<qt>Library SHA-256: "+text(archive_->sha256())+"<br/>Member identity: "+text(member.identity).toHtmlEscaped()+"<br/>Payload SHA-256: "+text(member.sha256)+"<br/>Member payload offset: 0x"+QString::number(member.data_offset,16)+"</qt>");
}
void SymbolPage::adopt_base(const diff::RebuiltInput& input, std::string selector, BaseStamp stamp,
                          const QDateTime& modified)
{
    const QFileInfo object(path_);
    const bool same_object = object.absoluteFilePath() == base_built_path_;
    const bool rewritten = same_object && stamp[0] != base_stamp_[0];
    // Scores read from another file say nothing about this one.
    // Nor does a score from another file say what a build did to this one.
    if (!same_object) { object_scores_.reset(); object_scores_key_.clear(); score_change_.clear(); compared_symbol_.clear(); }
    base_rebuilt_ = base_rebuilt_ || rewritten;
    object_unchanged_ = build_finished_ && same_object && !rewritten;
    build_finished_ = false; base_built_ = modified; base_built_path_ = object.absoluteFilePath(); base_stamp_ = std::move(stamp);
    loading_=false;pending_member_prompt_=false;base_problem_.clear();base_=std::make_shared<const diff::Object>(input.object);
    captured_pdb_path_=input.object.debug_types().source==diff::DebugTypeSource::ResolvedTypeServer?pdb_path_:QString{};
    archive_=input.archive?std::make_shared<const diff::Archive>(*input.archive):nullptr;archive_member_=input.member;
    base_is_archive_=input.archive.has_value();member_selector_=std::move(selector);base_symbol_.reset();update_member_label();
    if(const auto choice=std::exchange(reread_choice_,std::nullopt);choice&&same_object&&!package_source()) {
        const auto named=symbols_named(*base_,choice->name);
        if(choice->occurrence<named.size())base_symbol_=named[choice->occurrence];
    }
    fill_symbols();
    if(!package_source()&&selector_.empty())for(int row=0;row<symbols_->count();++row){
        const auto symbol=symbols_->item(row)->data(Qt::UserRole);
        if(symbol.isValid()){selector_=base_->symbols()[static_cast<std::size_t>(symbol.toULongLong())].name;target_->setText(text(selector_));break;}
    }
    refresh();actions();
}
void SymbolPage::load_base(bool prompt_for_member)
{
    pending_member_prompt_=pending_member_prompt_||prompt_for_member;
    output_reads().check_outside_compile();
    object_changed_=false;
    if(reads_suspended_)refresh_on_focus_=true;
    if(reads_suspended_||build_active_||path_.isEmpty()){actions();return;}
    // The same object read again gets new symbol numbers, so the chosen symbol is found again by name and place.
    reread_choice_.reset();
    if(base_&&base_symbol_&&*base_symbol_<base_->symbols().size()){
        const auto& name=base_->symbols()[*base_symbol_].name;
        const auto named=symbols_named(*base_,name);
        // A compiler's number repeats between builds, so it names nothing across a rebuild.
        if(const auto at=std::ranges::find(named,*base_symbol_);at!=named.end()&&!diff::bare_numbered_name(name))
            reread_choice_=RereadChoice{name,static_cast<std::size_t>(at-named.begin())};
    }
    pdb_failed_=false;loading_=true;base_.reset();base_symbol_.reset();archive_.reset();archive_member_.reset();update_member_label();base_problem_.clear();
    ++request_;runner_->cancel();view_->cancel();const auto request=++base_request_;
    struct Read {
        std::optional<diff::RebuiltInput> input;
        std::optional<diff::Archive> archive;
        std::string issue, selector;
        BaseStamp stamp;
        QDateTime modified;
        bool pdb_failure = false;
    };
    auto result=std::make_shared<Read>();const auto path=native_path(path_);const auto library=base_is_archive_;const auto selector=member_selector_;const auto pdb=pdb_path_.isEmpty()?std::filesystem::path{}:native_path(pdb_path_);
    // A typed linkage name chooses among library members of the same name; a stable ID does not.
    const auto symbol=selector_is_id_?std::string{}:selector_;
    QPointer<SymbolPage> self(this);set_working_status(library ? "Loading library…" : "Loading your object…");actions();
    watch_object();
    const auto scores = context_->project_scores();
    base_runner_->submit([self,path,library,selector,symbol,result,pdb,request,scores,blocked=blocked_writer_,
                          limit=scores->write_wait_limit()](std::stop_token stop){
        NativeTaskControl control;control.stop_token=stop;
        std::filesystem::file_time_type write_time;
        const auto waiting = [self,request]{
            QMetaObject::invokeMethod(self.data(),[self,request]{
                if (self && self->base_request_ == request && self->loading_)
                    self->set_status("The object is being written.", true);
            });
        };
        result->stamp[0] = wait_for_settled_inputs(std::span(&path,1),{},&control,waiting,&scores->input_focus(),&write_time,limit);
        auto wait = output_read_wait(control, scores->input_focus(), waiting,
                                    blocked.empty() ? std::set<std::filesystem::path>{}
                                                    : std::set{blocked.lexically_normal()}, limit);
        const auto set_date = [&](std::filesystem::file_time_type changed) {
            const auto system_time = std::chrono::clock_cast<std::chrono::system_clock>(changed);
            result->modified = QDateTime::fromMSecsSinceEpoch(
                std::chrono::duration_cast<std::chrono::milliseconds>(system_time.time_since_epoch()).count());
        };
        if (result->stamp[0])
            set_date(write_time);
        wait.captured_stamp = [&](std::filesystem::file_time_type changed, std::uintmax_t bytes) {
            result->stamp[0] = input_stamp(path, bytes, changed.time_since_epoch().count());
            set_date(changed);
        };
        const detail::ScopedOutputReadWait settle_at_open(wait);
        if(!library)result->input.emplace(diff::capture_rebuilt_input(path,{},&control));
        else {
            result->archive.emplace(diff::load_archive(path,{},&control));
            if(selector.empty())return;
            try{const auto index=result->archive->select(selector,&control,symbol);
                if(const auto& member=result->archive->members()[index];member.import)
                    throw ValidationError(diff::import_record_text(member)+" Compare the import on the Imports tab of a linked comparison.");
                result->input.emplace(diff::capture_rebuilt_member(*result->archive,index,&control));result->selector=remembered_member(*result->archive,index,&control);}
            catch(const TaskCancelled&){throw;}catch(const ValidationError& error){result->issue=error.what();return;}
        }
        if(!pdb.empty()){
            result->pdb_failure=true;
            result->stamp[1] = input_stamp(std::span(&pdb, 1), {}, &control);
            *result->input=diff::capture_rebuilt_type_server(*result->input,pdb,&control);
            result->pdb_failure=false;
        }
    },[self,request,result](std::exception_ptr error,auto){
        if(!self||request!=self->base_request_)return;self->loading_=false;
        if (error) {
            self->pdb_failed_ = result->pdb_failure;
            try {
                std::rethrow_exception(error);
            } catch (const InputWaitInterrupted& wait) {
                self->refresh_on_focus_ = true;
                if (wait.reason != InputWaitInterrupted::Unfocused) {
                    if (wait.reason == InputWaitInterrupted::Locked)
                        self->blocked_writer_ = wait.path;
                    self->set_status(wait.message(), true);
                }
            } catch (const std::exception&) {
                self->show_failure(error, Failure::ObjectRead);
            }
            self->actions();
            if (self->pdb_failed_ && !self->pdb_override_ && !self->package_source())
                self->refresh();
            return;
        }
        self->blocked_writer_.clear();
        if(result->input){self->adopt_base(*result->input,result->selector,result->stamp,result->modified);return;}
        self->base_stamp_ = result->stamp;
        self->base_built_ = result->modified;
        self->archive_=std::make_shared<const diff::Archive>(*result->archive);self->update_member_label();
        self->base_problem_out_of_date_ = !result->issue.empty();
        self->base_failure_ = Failure::None;
        self->base_problem_ = result->issue.empty()
                                  ? "Choose an object in a library to compare."
                                  : text(result->issue).left(4096) + " · Choose an object in a library.";
        self->set_status(self->base_problem_, self->base_problem_out_of_date_, self->base_failure_);
        self->actions();
        if(self->pending_member_prompt_){self->pending_member_prompt_=false;self->choose_archive_member();}
    });
}
void SymbolPage::choose_archive_member()
{
    if (property("workspacePage").toBool() && (!explicit_base_ || !base_is_archive_)) {
        emit workspaceMemberRequested();
        return;
    }
    if(reads_suspended_||build_active_||loading_||!archive_)return;
    if(member_dialog_){member_dialog_->raise();return;}
    QPointer<SymbolPage> self(this);const auto archive=archive_;const auto path=path_;
    const auto initial=archive_member_?text("id:"+archive->members()[*archive_member_].identity):member_selector_.size()<=4096?text(member_selector_):QString{};
    QPointer<ArchiveMemberDialog> picker=new ArchiveMemberDialog(*archive,initial,this,selector_is_id_?std::string{}:selector_);member_dialog_=picker;
    const auto outcome=picker->exec();const auto selected=picker?picker->selected():std::optional<std::size_t>{};if(picker)picker->deleteLater();
    if(!self)return;member_dialog_.clear();const auto deferred=deferred_archive_refresh_;deferred_archive_refresh_=false;
    if(outcome!=QDialog::Accepted||!selected){if(deferred&&!reads_suspended_)reload_inputs();else actions();return;}
    if(reads_suspended_||loading_||!base_is_archive_||path_!=path||!archive_||archive_->sha256()!=archive->sha256()){
        set_status("The library changed on disk. Choose the object again.");actions();return;
    }
    if(deferred){member_selector_="id:"+archive->members()[*selected].identity;reload_inputs();return;}
    load_archive_member(*selected);
}
void SymbolPage::load_archive_member(std::size_t index)
{
    if(reads_suspended_||build_active_||!archive_||index>=archive_->members().size())return;
    const auto archive=archive_;member_selector_="id:"+archive->members()[index].identity;
    pdb_failed_=false;loading_=true;base_.reset();archive_member_.reset();base_symbol_.reset();reread_choice_.reset();update_member_label();
    ++request_;runner_->cancel();view_->cancel();const auto request=++base_request_;
    auto result=std::make_shared<std::optional<diff::RebuiltInput>>();auto selector=std::make_shared<std::string>();auto failed=std::make_shared<bool>(false);
    const auto pdb=pdb_path_.isEmpty()?std::filesystem::path{}:native_path(pdb_path_);QPointer<SymbolPage> self(this);
    set_working_status("Reading the selected object in a library…");
    actions();
    base_runner_->submit([archive,index,result,selector,pdb,failed](std::stop_token stop){
        NativeTaskControl control;control.stop_token=stop;result->emplace(diff::capture_rebuilt_member(*archive,index,&control));
        *selector=remembered_member(*archive,index,&control);
        if(!pdb.empty()){*failed=true;**result=diff::capture_rebuilt_type_server(**result,pdb,&control);*failed=false;}
    },[self,request,result,selector,failed](std::exception_ptr error,auto){
        if(!self||request!=self->base_request_)return;self->loading_=false;
        if (error) {
            self->pdb_failed_ = *failed;
            self->show_failure(error, Failure::ObjectRead);
            self->actions();
            return;
        }
        self->adopt_base(**result,*selector,self->base_stamp_, self->base_built_);
    });
}
void SymbolPage::update_build_context()
{
    if (!build_panel_) return;
    BuildProjectContext context; context.configuration = session_.info().diff_configuration; context.object_settings=session_.info().object_settings;
    context.generation = session_.info().generation; context.editable = session_.info().loaded && !session_.busy();
    context.project_epoch = session_.revision_epoch();
    context.stable = session_.info().loaded && !session_.busy();
    if (!build_unit_id_.empty() && build_unit_generation_ == context.generation && build_unit_selection_ == selector_
        && build_unit_scope_ == comparison_unit_ && (!view_ || !package_source()))
        context.unit = build::SharedBuildUnit{build_unit_id_, build_unit_object_, {}, build_unit_name_};
    else if (!workspace_unit_id_.empty() && path_ == workspace_unit_path_ && (!view_ || !package_source())) {
        if (workspace_unit_ && workspace_unit_generation_ == context.generation)
            context.unit = build::SharedBuildUnit{workspace_unit_->id, workspace_unit_->object_path, {}, workspace_unit_->name};
        else if (context.stable && workspace_unit_asked_ != context.generation) {
            workspace_unit_asked_ = context.generation;
            const auto request = workspace_object_request_; const auto unit = workspace_unit_id_;
            QPointer<SymbolPage> self(this);
            session_.read_build_unit(unit, [self, request, unit](BuildUnitCapture capture) {
                if (!self || request != self->workspace_object_request_ || unit != self->workspace_unit_id_) return;
                if (capture.unit && capture.generation == self->session_.info().generation) {
                    self->workspace_unit_ = std::move(capture.unit); self->workspace_unit_generation_ = capture.generation;
                } else if (self->session_.busy() || capture.generation != self->session_.info().generation)
                    self->workspace_unit_asked_ = UINT64_MAX;
                self->update_build_context();
            }, true, workspace_unit_channel_);
        }
    }
    if(context.unit && context.object_settings) {
        context.unit->settings_resolved=true;
        if(const auto entry=context.object_settings->units.find(context.unit->id);entry!=context.object_settings->units.end())context.unit->settings=entry->second;
        if(const auto key=context.object_settings->keys.find(context.unit->id);key!=context.object_settings->keys.end())context.unit->settings_key=key->second;
    }
    const auto unit_before = build_panel_->open_unit();
    build_panel_->set_project_context(std::move(context));
    if (open_source_) open_source_->setEnabled(build_panel_->source_file().has_value());
    // A failed build of one unit shows only with that unit, so the header follows the open unit.
    if (build_failure_unit_ && build_panel_->open_unit() != unit_before) update_chrome();
}
void SymbolPage::compare_project_row(std::shared_ptr<const ProjectScoreRow> row)
{
    if (!row) return;
    view_->set_name_apply_warning({});
    setProperty("projectRowFacts",QVariant::fromValue(QJsonObject{}));
    remember_pair_after_compare_ = false;
    row_refresh_.reset();
    // The same symbol, opened again, leaves its result on the page until the new one replaces it. Another function of
    // the same comparison and object leaves the last diff on the page too, and the banner says whose diff it is.
    // Any other symbol empties the page while its own comparison is prepared.
    const auto displayed = displayed_project_row_.lock();
    const bool same_symbol = displayed && std::ranges::all_of(
        std::array{"input", "member_identity", "base_symbol_index", "name_sha256", "symbol_id"},
        [&](const char* key) { return displayed->facts[key] == row->facts[key]; });
    if (!same_symbol && (displayed || result_)) {
        // Another function of the same comparison and object: the last diff stays in the view, marked out of date by
        // the banner, until the new one replaces it, so a step never shows an empty page. Its actions are off,
        // because the page's request moves on.
        // A pair just recorded in the list does the same: the last diff of its object stays until the pair's own
        // diff is ready, also when the list came from a newer comparison of the object.
        const bool hold = displayed && (displayed->frame == row->frame || pending_pair_matches(row->facts)) &&
                          displayed->facts["input"] == row->facts["input"] &&
                          displayed->facts["member_identity"] == row->facts["member_identity"];
        if (hold) {
            ++request_;
            provisional_shown_ = false; status_->setProperty("provisional", false);
            ++provisional_request_;
            if (provisional_runner_) provisional_runner_->cancel();
            name_proposals_.reset();
            comparison_summary_.clear(); comparison_status_.clear(); score_change_.clear();
            held_rows_ = true;
        } else
            clear_comparison();
        // The banner says first which function is being opened. While the last diff stays, it also says that the diff
        // on the page is still the one before.
        const auto raw_name = [](const QJsonObject& facts) { return facts["original_name"].toString(facts["name"].toString()); };
        std::pair<QString, QString> names{raw_name(row->facts), hold ? raw_name(displayed->facts) : QString{}};
        if (!raw_names_->isChecked()) names = readable_symbol_names(names.first, names.second);
        const auto banner_name = [](const QString& name) { return elide_middle(printable_symbol_name(name), ui::menu_name_characters); };
        set_status(hold ? QString("Comparing %1… Showing %2 until it is ready.").arg(banner_name(names.first), banner_name(names.second))
                        : QString("Comparing %1…").arg(banner_name(names.first)), hold);
        // At once: when the comparison waits for the worker, nothing else redraws the banner and the header until it ends.
        update_chrome();
    }
    displayed_project_row_.reset();
    if (!pending_pair_matches(row->facts)) pending_pair_symbol_.clear();
    project_row_basis_ = row;
    project_row_ = std::move(row); adopt_project_options_ = true;
    refresh_project_row();
}
void SymbolPage::set_pending_pair(const QJsonObject& rebuilt, const QString& symbol)
{
    pending_pair_row_ = rebuilt;
    pending_pair_symbol_ = symbol;
}
bool SymbolPage::pending_pair_matches(const QJsonObject& facts) const
{
    if (pending_pair_symbol_.isEmpty()) return false;
    for (const auto* key : {"input", "member_identity", "base_symbol_index", "name_sha256"})
        if (facts[key] != pending_pair_row_[key]) return false;
    return true;
}
void SymbolPage::configure_workspace(bool previous_scores)
{
    previous_workspace_scores_ = previous_scores;
    setProperty("workspacePage",true);
    auto* advanced=options_->section("Advanced");
    advanced->addWidget(package_filter_);
    advanced->addWidget(package_symbols_);
    advanced->addWidget(package_matches_);
}
void SymbolPage::set_module_availability(std::function<std::pair<bool, QString>(const QJsonObject&)> rule)
{
    module_availability_ = std::move(rule);
    add_to_module_->setVisible(bool(module_availability_));
    connect(&session_, &Session::infoChanged, this, &SymbolPage::update_add_to_module, Qt::UniqueConnection);
    update_add_to_module();
}
QJsonObject SymbolPage::add_to_module_facts() const
{
    // The project row on screen: shown, current, and compared against the applied mapping.
    if (!project_row_ || package_source() || view_->source() != static_cast<int>(DiffTargetSource::Applied) ||
        project_row_->frame->capture.source != DiffTargetSource::Applied)
        return {};
    const auto shown = property("projectRowFacts").toJsonObject();
    return shown == project_row_->facts ? shown : QJsonObject{};
}
void SymbolPage::update_add_to_module()
{
    if (!add_to_module_ || !module_availability_) return;
    const auto facts = add_to_module_facts();
    const auto [enabled, reason] = view_->source() != static_cast<int>(DiffTargetSource::Applied)
        ? std::pair<bool, QString>{false, "Choose Applied mapping before adding a symbol to its module."}
        : facts.isEmpty() && (!selector_.empty() || project_row_)
        ? std::pair<bool, QString>{false, "Open this symbol from its object's row to add it to its module."}
        : module_availability_(facts);
    // The row's object with no module opens the Create module review, so the action says so.
    bool creating = false;
    if (!facts.isEmpty())
        for (const auto& value : project_row_->frame->document["inputs"].toArray())
            if (const auto input = value.toObject();
                input["path"] == facts["input"] && input["member_identity"].toString() == facts["member_identity"].toString()) {
                creating = !input["module_id"].isString();
                break;
            }
    add_to_module_->setText(creating ? QString("Create module…") : QString("Add to module…"));
    add_to_module_->setEnabled(enabled);
    add_to_module_->setToolTip(reason);
    add_to_module_->setStatusTip(reason);
}

void SymbolPage::clear_workspace_selection()
{
    unit_open_problem_.clear();
    const bool had_selection = !path_.isEmpty() || !selector_.empty();
    ++workspace_object_request_;++request_;runner_->cancel();view_->cancel();
    project_row_.reset();project_row_basis_.reset();row_refresh_.reset();project_options_pending_=false;
    pending_pair_symbol_.clear();
    setProperty("projectRowFacts",QVariant::fromValue(QJsonObject{}));
    base_.reset();base_symbol_.reset();selector_.clear();path_.clear();opened_unit_.clear();comparison_unit_.clear();
    archive_.reset();archive_member_.reset();base_is_archive_=false;member_selector_.clear();failure_=Failure::None;base_problem_.clear();update_member_label();
    file_->clear(); target_->clear();
    if (had_selection)
        unit_filter_->clear();
    build_unit_id_.clear();build_unit_generation_=0;
    workspace_unit_id_.clear();workspace_unit_path_.clear();workspace_unit_.reset();
    clear_comparison();actions();update_build_context();
}
void SymbolPage::set_workspace_object(QString path, QString unit, std::shared_ptr<const diff::Object> object)
{
    if (selector_.empty() && base_ != object) {
        base_ = std::move(object);
        explicit_base_ = bool(base_);
        base_symbol_.reset();
        base_problem_.clear();
        fill_symbols();
        actions();
    }
    // A new comparison of the same object does not change what Build builds, so watching its source goes on.
    const auto generation=session_.info().generation;const auto id=utf8(unit);
    if (path==path_ && !id.empty() && ((id==build_unit_id_ && build_unit_generation_==generation) ||
        (id==workspace_unit_id_ && path==workspace_unit_path_ && workspace_unit_ && workspace_unit_generation_==generation))) {
        update_build_context();
        return;
    }
    path_=path;file_->setText(path);++workspace_object_request_;
    build_unit_id_.clear();build_unit_generation_=0;
    // update_build_context reads the unit, and reads it again after a busy or changed mapping.
    workspace_unit_id_=utf8(unit);workspace_unit_path_=path;workspace_unit_.reset();
    workspace_unit_generation_=UINT64_MAX;workspace_unit_asked_=UINT64_MAX;
    update_build_context();
}
void SymbolPage::refresh_data_scope()
{
    // The scope control compares two views of the same captured allocation.
    // It does not ask to reopen the object or its PDB.
    if (project_row_ && project_row_ == displayed_project_row_.lock() && !row_refresh_ && !project_options_pending_ &&
        !reads_suspended_ && !build_active_ && !session_.busy() &&
        capture_.generation == session_.info().generation && capture_.epoch == session_.revision_epoch() &&
        report_preferences(capture_.revision) == project_row_->preferences && ignore_masks_->isChecked() == project_row_->ignore_masks) {
        install_project_row(project_row_, true);
        return;
    }
    refresh();
}
void SymbolPage::refresh_project_row(bool changed_outputs, bool by_hand)
{
    if (!project_row_ || project_options_pending_ || reads_suspended_ || build_active_ || session_.busy()) { actions(); return; }
    if (!folder_problem_.isEmpty() && result_) {
        row_refresh_.reset();
        show_object_problem(folder_problem_, true);
        return;
    }
    const auto scores = context_->project_scores();
    // A result rescored with local criteria can describe only one object. Use
    // the source report to find the next revision of the selected comparison.
    const auto selected = project_row_basis_;
    const auto basis = selected->frame;
    const auto frame = scores->frame_for_row(*selected);
    const bool stale = !frame || frame->capture.generation != session_.info().generation ||
                       frame->capture.epoch != session_.revision_epoch();
    if (row_refresh_ && row_refresh_->comparison_request == request_ &&
        (!changed_outputs || row_refresh_->changed_outputs) && (!by_hand || row_refresh_->by_hand)) {
        // Criteria are read when the replacement frame arrives. Do not let a passive refresh interrupt a reload.
        actions(); return;
    }
    if (stale && !changed_outputs && !scores->refresh_after_mapping(*basis)) {
        set_status("Scores out of date. Choose Refresh to check this row again.", true);
        show_last_comparison("Scores out of date. Choose Refresh to check this row again.", true, false);
        actions(); return;
    }
    // The function alone can be compared now; the object's comparison replaces it when it lands.
    const bool quick = provisional_eligible(*selected);
    if ((stale || changed_outputs) && scores->affected_refresh_active() && !by_hand) {
        const bool proven = !changed_outputs && frame && frame->scores_generation == session_.info().generation &&
                            frame->capture.epoch == session_.revision_epoch();
        if (proven) {
            const QString status = "Scores unchanged by the mapping edit. Press Refresh before making edits.";
            set_status(status, false);
            show_last_comparison(status, false, false);
        } else {
            set_waiting_status(quick ? "Comparing this function again…" : "Waiting for the open object's comparison.");
            show_last_comparison(status_->text(), true, false);
            if (quick) compare_open_row_directly(changed_outputs);
        }
        actions();
        return;
    }
    if (stale || changed_outputs) {
        set_waiting_status("Scores are out of date. Comparing the current mapping…");
        show_last_comparison(status_->text(), true, false);
        if (quick) compare_open_row_directly(changed_outputs);
        const auto refresh = std::make_shared<ProjectRowRefresh>(ProjectRowRefresh{request_, changed_outputs, by_hand});
        row_refresh_ = refresh;
        QPointer<SymbolPage> self(this);
        session_.read_image_context([self, scores, selected, refresh](ImageContextCapture capture) {
            if (!self || self->row_refresh_ != refresh) return;
            self->row_refresh_.reset();
            if (refresh->comparison_request != self->request_ || !self->project_row_ || self->project_row_basis_ != selected ||
                self->reads_suspended_ || self->build_active_ || self->session_.busy()) return;
            scores->recompare(std::move(capture), refresh->changed_outputs, selected->frame, {}, refresh->by_hand);
        }, basis->capture.source);
        actions(); return;
    }
    row_refresh_.reset();
    // A rebuild can move the symbol in its object's symbol table; same_symbol_row finds it by name then.
    qsizetype same = -1;
    if (const auto& identity = project_row_basis_->facts; identity["state"] != "not-built") {
        const auto scope = frame->document["comparison_scope"].toObject();
        const auto path = identity["input"].toString();
        const auto member = scope.isEmpty() ? current_member(*frame, path, identity["member_identity"].toString(),
                                                             identity["member_name"].toString())
                                            : scope["member_identity"].toString();
        // Without the object there is nothing to compare or to look the symbol up in. The last diff stays.
        if (const auto problem = input_read_problem(*frame, path, member)) {
            show_object_problem(problem.text, problem.kind == InputReadProblem::Kind::Missing);
            return;
        }
        same = same_symbol_row(*frame, identity, path, member);
        // The mapping no longer pairs the definition; the definition alone would show an empty diff. The workspace
        // shows what the original can pair with in place of this page, as for a symbol gone from its object. While
        // the page is still on screen its last diff stays; once the list replaces it, the comparison is let go.
        if (same >= 0 && lost_pair(identity, frame->symbols[same].toObject())) {
            row_refresh_.reset();
            if (!isVisible())
                clear_comparison();
            set_status(QString("%1 has no pair in this mapping. Choose its definition to pair them again.")
                           .arg(printable_symbol_name(identity["name"].toString().left(256))),
                       true);
            actions();
            return;
        }
    }
    const bool not_built = project_row_basis_->facts["state"] == "not-built";
    for (qsizetype index = not_built ? 0 : std::max<qsizetype>(same, 0); index < frame->symbols.size() && (not_built || same >= 0);
         ++index) {
        const auto facts = frame->symbols[index].toObject();
        const auto& identity = project_row_basis_->facts;
        if (not_built) {
            if (facts["state"] != "not-built" || facts["symbol_id"] != identity["symbol_id"]) continue;
        } else if (index != same)
            break;
        if (facts["scores_out_of_date"].toBool()) {
            set_status("The open object scores are out of date. Some other objects could not be checked.", true);
            actions();
            return;
        }
        if (facts.contains("writing_problem")) {
            set_status(facts["writing_problem"].toString(), true);
            actions();
            return;
        }
        auto selected = scores->row(frame,facts);
        if (project_row_basis_->frame == frame && project_row_basis_->facts == facts)
            selected = project_row_basis_;
        else project_row_basis_ = selected;
        const auto displayed = displayed_project_row_.lock();
        // A replay's inventory can mark a stamp invalid when the on-disk
        // file is gone. The capture's size, write time and content still identify it.
        const bool same_captured_object = displayed && project_row_ == displayed && selected->object &&
            selected->object->sha256() == displayed->object->sha256() && selected->path == displayed->path &&
            selected->stamp.size == displayed->stamp.size && selected->stamp.write_time == displayed->stamp.write_time &&
            facts["member_identity"] == displayed->facts["member_identity"] && facts["base_symbol_index"] == displayed->facts["base_symbol_index"];
        // A new report can compare a changed mapping against the entire last
        // capture. This is not evidence that an output on disk is still current.
        const bool mapping_replay = same_captured_object &&
            frame->capture.epoch == displayed->frame->capture.epoch && frame->capture.generation != displayed->frame->capture.generation &&
            frame->inputs.fully_resident();
        const bool local_options = !adopt_project_options_;
        const auto local_preferences = report_preferences(frame->capture.revision);
        const bool local_ignore = ignore_masks_->isChecked();
        adopt_project_options_ = false;
        const auto request = ++request_;
        QPointer<SymbolPage> self(this);
        const auto replayed_object = mapping_replay ? selected->object : nullptr;
        // A row whose comparison was not kept is compared again with its whole object. The function alone is
        // compared meanwhile, so the page does not stay empty.
        const bool kept = selected->object && (!selected->facts["strict_percent"].isDouble() ||
                                               (local_options ? false : selected->comparison.valid()));
        if (!kept && !(displayed && displayed->facts["symbol_id"] == facts["symbol_id"] && result_) && provisional_eligible(*selected))
            compare_open_row_directly(false);
        scores->materialize(selected, [self, request, replayed_object](std::shared_ptr<const ProjectScoreRow> row, QString problem) {
            if (!self || request != self->request_) return;
            if (!problem.isEmpty()) { self->show_failure(problem); emit self->projectRowPresented({},problem); return; }
            if (!row || row->frame->capture.generation != self->session_.info().generation ||
                row->frame->capture.epoch != self->session_.revision_epoch()) {
                // The mapping changed meanwhile: compare the open row against the new one.
                if (!self->session_.busy())
                    QTimer::singleShot(0, self, [self, request] { if (self && request == self->request_) self->refresh_project_row(); });
                return;
            }
            const bool same_object = replayed_object && row->object && replayed_object->sha256() == row->object->sha256();
            self->install_project_row(std::move(row), same_object);
        }, local_options ? std::optional(local_preferences) : std::optional<DiffPreferences>{}, local_ignore, this);
        return;
    }
    clear_comparison();
    set_status("This symbol changed. Choose its current row at Project.", true);
    actions();
}
void SymbolPage::show_last_comparison(const QString& status, bool out_of_date, bool working)
{
    // A result already on the page stays. A row opened while out of date shows its last comparison, if its object
    // is still the one compared, instead of an empty page.
    const auto row = project_row_basis_;
    const auto displayed = displayed_project_row_.lock();
    const auto same_symbol = [&] {
        for (const auto* key : {"input", "member_identity", "base_symbol_index", "name_sha256", "symbol_id", "state"})
            if (displayed->facts[key] != row->facts[key])
                return false;
        return true;
    };
    if (!row || (displayed && same_symbol()) || !row->object || !row->object_stamp_matches())
        return;
    last_comparison_status_ = LastComparisonStatus{status, out_of_date, working};
    install_project_row(row);
}
namespace {
// The open row's quick comparison runs while another application has focus too, so it waits for a rebuilt object
// that is still being written instead of giving up when focus leaves diffzilla.
const std::atomic_bool open_row_focus{true};
// One original symbol compared with its pair in one object, without the rest of the object. refresh() and the
// open row's quick comparison both use it, so the two show the same rows for the same inputs.
struct DirectComparison {
    std::shared_ptr<const diff::Object> base;
    std::optional<std::size_t> selected_base;
    std::optional<diff::PairingRule> report_rule;
    std::shared_ptr<DiffTargetCapture> input;
    std::optional<bool> mask_override;
    diff::CompareOptions compare_options;
    std::shared_ptr<const diff::Archive> archive;
    std::optional<std::size_t> member;
    std::shared_ptr<const UnitSymbolScores> known_links;
    std::filesystem::path object_path;
    std::shared_ptr<ObjectScoreTask> score_memo;
    std::shared_ptr<const diff::Result> result;
    std::shared_ptr<const diff::SymbolInput> base_input;
    std::shared_ptr<const diff::ProjectMaskBinding> binding;
    std::shared_ptr<const diff::DataRecordComparison> records;
    std::size_t actual_base = 0;
    bool missing_base = false;
    std::shared_ptr<const UnitSymbolScores> full_scores;
};
// What the session read of the mapping side, for the open row's quick comparison, which waits here for it.
// Abandoned when the session's read gives nothing to compare.
struct TargetHandoff {
    std::mutex mutex;
    std::condition_variable_any ready;
    bool delivered = false, abandoned = false;
    DiffPreferences preferences;
    // The type PDB the mapping's settings give, for an object whose row gave none.
    std::filesystem::path pdb;
};
struct DirectComparisonJob {
    DirectComparison value;
    TargetHandoff target;
};
void compare_directly(DirectComparison& job, NativeTaskControl& control);
} // namespace
void SymbolPage::set_waiting_status(const QString& what)
{
    const auto shown = result_ && compared_at_.isValid()
        ? QString(" Shown: the comparison from %1.").arg(compared_at_.toString("HH:mm:ss")) : QString{};
    set_status(what + shown, true, Failure::None, false);
}
bool SymbolPage::provisional_eligible(const ProjectScoreRow& row) const
{
    // The quick comparison pairs by the mapping's names, as the object's comparison does. A compiler's numbered name
    // is paired by what refers to it, and a library member needs its library: those rows wait for the object.
    const auto& facts = row.facts;
    // A definition just paired in the pair list has no original in its row yet; the mapping's pair gives it one.
    const bool paired = pending_pair_matches(facts) ||
                        (!facts["symbol_id"].toString().isEmpty() && facts["strict_percent"].isDouble());
    return !package_source() && view_->source() == static_cast<int>(DiffTargetSource::Applied) &&
           row.frame->capture.source == DiffTargetSource::Applied && facts["state"] != "not-built" &&
           paired && !facts.contains("linked") &&
           !facts["member_identity"].isString() && !diff::numbered_compiler_name(utf8(facts["name"].toString()));
}
bool SymbolPage::names_pending() const
{
    // A comparison still being drawn plans its names when it is shown.
    const auto busy = [](const std::unique_ptr<LatestTaskRunner>& runner) { return runner && (runner->active() || runner->pending()); };
    return busy(name_runner_) || (project_row_ && (busy(runner_) || request_ != displayed_request_));
}
bool SymbolPage::mapping_editable() const
{
    // An edit that changes only the mapping and is checked against the mapping's generation. The object's other
    // rows (COMDAT choice, other modules) do not decide it, so it need not wait for the object's comparison.
    // The compared object must still be the one on disk.
    return current() && capture_.source == DiffTargetSource::Applied && (!project_row_ || !object_changed_);
}
void SymbolPage::compare_open_row_directly(bool read_object)
{
    // A mapping edit compares with the object the row already read, as the object's comparison does. A rebuild
    // reads the object again.
    const auto row = project_row_basis_;
    if (!row || !provisional_eligible(*row) || reads_suspended_ || build_active_ || session_.busy()) return;
    if (!read_object && (!row->object || !row->object_stamp_matches())) return;
    if (!provisional_runner_)
        provisional_runner_ = std::make_unique<LatestTaskRunner>("diff-open-function");
    const auto request = ++provisional_request_;
    provisional_runner_->cancel();
    const auto& facts = row->facts;
    const auto selection = pending_pair_matches(facts) ? pending_pair_symbol_
        : facts["emission_id"].isString() ? facts["emission_id"].toString() : facts["symbol_id"].toString();
    // The type PDB the object's comparison used, if it used one.
    std::filesystem::path pdb;
    if (row->object && row->object->debug_types().source == diff::DebugTypeSource::ResolvedTypeServer)
        for (const auto& value : row->frame->document["inputs"].toArray())
            if (const auto input = value.toObject(); input["path"] == facts["input"] && input["discovered_pdb"].isString())
                pdb = native_path(input["discovered_pdb"].toString());
    QPointer<SymbolPage> self(this);
    auto job = std::make_shared<DirectComparisonJob>();
    job->value.object_path = native_path(row->path);
    const bool reread = read_object;
    auto object = std::make_shared<std::shared_ptr<const diff::Object>>(reread ? nullptr : row->object);
    auto built = std::make_shared<QDateTime>();
    const auto scores = context_->project_scores();
    // The job waits for a written object to settle while the session reads the mapping side, and reads an object
    // diffzilla's own build wrote at the same time; the comparison waits for both.
    provisional_runner_->submit([job, reread, pdb, object, built, file = row->path,
                                 limit = scores->write_wait_limit()](std::stop_token stop) {
        NativeTaskControl control; control.stop_token = stop;
        const auto add_types = [&](diff::RebuiltInput& input, const std::filesystem::path& types) {
            try { input = diff::capture_rebuilt_type_server(input, types, &control); }
            catch (const TaskCancelled&) { throw; }
            catch (const std::exception&) {} // Compared without the PDB's types until the object's comparison lands.
        };
        auto& target = job->target;
        const auto wait_for_target = [&] {
            std::unique_lock lock(target.mutex);
            if (!target.ready.wait(lock, stop, [&] { return target.delivered || target.abandoned; }) || target.abandoned)
                throw TaskCancelled{};
        };
        std::optional<diff::RebuiltInput> input;
        std::filesystem::file_time_type write_time;
        if (reread) {
            const auto path = job->value.object_path;
            wait_for_settled_inputs(std::span(&path, 1), {}, &control, {}, &open_row_focus, &write_time, limit);
            // An object diffzilla's own build wrote is read at once. One another program wrote is read only for a
            // request that is still current, so a request that a later write replaces reads nothing.
            std::error_code error;
            const auto size = std::filesystem::file_size(path, error);
            if (error || !is_final_output(path, write_time, size)) wait_for_target();
            auto wait = output_read_wait(control, open_row_focus, {}, {}, limit);
            const detail::ScopedOutputReadWait settle_at_open(wait);
            input = diff::capture_rebuilt_input(path, {}, &control);
            if (!pdb.empty()) add_types(*input, pdb);
        }
        wait_for_target();
        if (input) {
            if (pdb.empty() && !target.pdb.empty()) {
                auto wait = output_read_wait(control, open_row_focus, {}, {}, limit);
                const detail::ScopedOutputReadWait settle_at_open(wait);
                add_types(*input, target.pdb);
            }
            *object = std::make_shared<const diff::Object>(input->object);
            const auto system_time = std::chrono::clock_cast<std::chrono::system_clock>(write_time);
            *built = QDateTime::fromMSecsSinceEpoch(
                std::chrono::duration_cast<std::chrono::milliseconds>(system_time.time_since_epoch()).count());
        }
        job->value.base = *object;
        if (!job->value.score_memo)
            job->value.score_memo = std::make_shared<ObjectScoreTask>(
                [capture = *job->value.input, base = *object, file, preferences = target.preferences,
                 masks = job->value.mask_override, stop] {
                    return ProjectScores::object_scores(capture, base, file, preferences, masks, stop);
                });
        compare_directly(job->value, control);
    }, [self, request, row, job, object, built](std::exception_ptr error, auto) {
        if (!self || request != self->provisional_request_ || self->project_row_basis_ != row || self->session_.busy()) return;
        auto& done = job->value;
        // A failure or a lost pair leaves the page as it is: the object's comparison says what happened.
        if (error || done.missing_base || done.input->generation != self->session_.info().generation ||
            done.input->epoch != self->session_.revision_epoch()) return;
        const bool same_object = *object == row->object;
        self->capture_ = *done.input; self->result_ = done.result; self->base_input_ = done.base_input;
        self->mask_binding_ = done.binding; self->record_comparison_ = done.records;
        self->record_selected_ = done.compare_options.analyze_data_padding && done.records && done.records->inputs.record_view_available();
        self->displayed_full_allocation_ = !done.compare_options.analyze_data_padding;
        self->one_side_ = OneSide::None;
        self->displayed_base_symbol_ = same_object ? std::optional(done.actual_base) : std::nullopt;
        self->displayed_request_ = self->request_;
        self->object_changed_ = false; self->object_problem_.clear();
        if (built->isValid()) self->base_built_ = *built;
        self->provisional_shown_ = true;
        self->compared_at_ = QTime::currentTime();
        self->status_->setProperty("provisional", true);
        self->name_proposals_.reset();
        const auto revision = self->session_.info().dirty ? QString("Mapping has unsaved changes") : QString("Mapping saved");
        const auto& scored = diff::scored_result(*self->result_);
        self->comparison_summary_ = revision + observed_summary(self->capture_.input.get()) + padding_summary(*self->result_);
        self->comparison_status_ = text(self->capture_.input->name).left(256) + " ↔ " + text(self->base_input_->name).left(256) + " · " + revision +
            QString(" · %1 strict · %2 code-only").arg(content_score(*self->result_), content_score(*self->result_, true)) +
            mask_summary(scored, self->mask_binding_.get()) + padding_summary(*self->result_) + observed_summary(self->capture_.input.get());
        self->status_->setToolTip(pairing_rule_tip(*self->base_input_));
        self->install_comparison_rows();
        self->update_comparison_status();
        self->explain_->setPlainText(diff_row_legend);
        self->actions(); self->update_data_view();
    });
    session_.read_diff_target(utf8(selection), {}, [self, request, row, pdb, read_object, job](DiffTargetCapture capture) {
        auto& target = job->target;
        const auto give = [&](bool delivered) {
            {
                const std::lock_guard lock(target.mutex);
                (delivered ? target.delivered : target.abandoned) = true;
            }
            target.ready.notify_all();
        };
        if (!self || request != self->provisional_request_ || self->project_row_basis_ != row ||
            !capture.input || capture.generation != self->session_.info().generation || self->session_.busy())
            return give(false);
        job->value.input = std::make_shared<DiffTargetCapture>(std::move(capture));
        job->value.compare_options = self->options();
        job->value.mask_override = self->ignore_masks_->isChecked() ? std::optional{false} : std::optional<bool>{};
        // The page's object scores belong to the object the page has open. A row compared before it is installed,
        // or an object read again, is scored for the object this job compares.
        if (!read_object && self->base_ && self->base_ == row->object)
            job->value.score_memo = self->object_score_task(*job->value.input);
        target.preferences = self->report_preferences(job->value.input->revision);
        if (pdb.empty() && row->object && row->object->debug_types().source == diff::DebugTypeSource::ResolvedTypeServer)
            if (const auto configured = diff::configured_type_pdb_path(job->value.input->revision,
                    ProjectScores::unit(job->value.input->revision, *job->value.input->input)))
                target.pdb = *configured;
        give(true);
    }, true, DiffTargetSource::Applied, {}, false);
}
void SymbolPage::install_project_row(std::shared_ptr<const ProjectScoreRow> row, bool use_previous_object)
{
    const auto last = std::exchange(last_comparison_status_, std::nullopt);
    if (!last) {
        // The row's own comparison replaces any quick one still running.
        ++provisional_request_;
        if (provisional_runner_) provisional_runner_->cancel();
        // A comparison of the current mapping says what the pair made of the row.
        if (row->frame->capture.generation == session_.info().generation) pending_pair_symbol_.clear();
    }
    if (!row->object || (!use_previous_object && !row->object_stamp_matches())) {
        object_changed_ = true;
        drop_held_rows();
        set_status("This object changed. Compare your objects again.", true);
        actions(); return;
    }
    const bool same_object = path_ == row->path;
    const auto previous_stamp = base_stamp_[0];
    remember_pair_after_compare_ = false;
    project_row_ = row;
    runner_->cancel(); base_runner_->cancel(); object_score_runner_->cancel();
    view_->cancel(); ++base_request_;
    base_ = row->object; path_ = row->path; file_->setText(path_);
    base_problem_.clear(); failure_=Failure::None; loading_ = false; explicit_base_ = true;
    archive_.reset(); archive_member_.reset(); base_is_archive_ = row->facts["member_identity"].isString();
    member_selector_ = base_is_archive_ ? "id:" + utf8(row->facts["member_identity"].toString()) : std::string{};
    update_member_label();
    if (base_is_archive_) {
        member_controls_->show(); member_label_->setText(row->facts["member_name"].toString());
        member_label_->setToolTip(row->facts["member_identity"].toString());
    }
    base_symbol_ = row->facts["base_symbol_index"].isDouble() ? std::optional(static_cast<std::size_t>(row->facts["base_symbol_index"].toInteger())) : std::nullopt;
    pdb_path_.clear(); captured_pdb_path_.clear();
    base_stamp_ = {};
    base_stamp_[0] = input_stamp(native_path(path_), row->stamp.size, row->stamp.write_time);
    const auto actual_stamp = base_stamp();
    const bool remote = network_path(path_);
    object_changed_ = !remote && actual_stamp[0] != base_stamp_[0];
    base_rebuilt_ = same_object && previous_stamp && previous_stamp != base_stamp_[0];
    object_unchanged_ = build_finished_ && same_object && !base_rebuilt_;
    build_finished_ = false;
    if (!same_object) { score_change_.clear(); compared_symbol_.clear(); base_built_ = {}; }
    if (!object_changed_ && !remote) base_built_ = QFileInfo(path_).lastModified();
    base_built_path_ = QFileInfo(path_).absoluteFilePath();
    watch_object();
    const auto& preferences = row->preferences;
    for (const auto [box, checked] : {std::pair{names_, preferences.name}, {addresses_, preferences.mapped_address},
        {values_, preferences.data_value}, {addends_, preferences.addend}, {storage_, preferences.storage},
        {types_, preferences.type}, {externs_, preferences.relax_externals}, {ignore_masks_, row->ignore_masks}}) {
        const QSignalBlocker blocked(box); box->setChecked(checked);
    }
    { const QSignalBlocker blocked(padding_policy_);
      padding_policy_->setCurrentIndex(padding_policy_->findData(static_cast<int>(diff::parse_padding_policy(preferences.padding)))); }
    const auto& source = row->frame->capture;
    preferences_configuration_ = source.revision.diff_configuration(); have_preferences_ = true;
    view_->set_source(static_cast<int>(source.source), false);
    project_row_ = row;
    object_scores_base_ = base_; object_scores_generation_ = source.generation;
    auto input = std::make_shared<DiffTargetCapture>();
    input->source = source.source; input->generation = source.generation; input->epoch = source.epoch;
    input->revision = source.revision; input->image = source.image;
    input->input = std::make_shared<const diff::SymbolInput>(row->comparison.valid() ? row->comparison.target() : diff::SymbolInput{});
    input->not_mapped = row->facts["symbol_id"].toString().isEmpty();
    for (const auto& symbol : source.revision.symbols()) if (text(symbol.id) == row->facts["symbol_id"].toString()) {
        input->symbol = symbol; break;
    }
    selector_ = std::string(diff::selection_id(*input->input));
    if (selector_.empty()) selector_ = utf8(row->facts["name"].toString());
    selector_is_id_ = row->comparison.valid();
    target_->setText(text(selector_));
    opened_unit_ = text(ProjectScores::unit(source.revision, *input->input));
    object_score_capture_ = *input;
    object_scores_key_ = object_scores_result_key_ = object_score_key(*input);
    const auto request = ++request_;
    const auto full = !view_->automatic_scope();
    auto rendered = std::make_shared<diff::ImageSymbolComparison>();
    auto scores = std::make_shared<std::shared_ptr<const UnitSymbolScores>>();
    auto names = std::make_shared<std::shared_ptr<const diff::NameProposalPlan>>();
    auto reason = std::make_shared<std::string>();
    const auto stamp = base_stamp_[0];
    // The object's scores depend on the comparison, the object and which of its inputs the row belongs to.
    const auto memo_key = row->facts["input"].toString() + '\n' + row->facts["member_identity"].toString() + '\n' +
        (row->facts["state"] == "not-built" ? row->facts["module_id"].toString() : QString{});
    std::shared_ptr<const UnitSymbolScores> known;
    if (row_scores_memo_.scores && row_scores_memo_.frame.lock() == row->frame && row_scores_memo_.object == row->object &&
        row_scores_memo_.key == memo_key)
        known = row_scores_memo_.scores;
    QPointer<SymbolPage> self(this);
    runner_->submit([row, input, rendered, full, scores, known](std::stop_token stop) {
        NativeTaskControl control; control.stop_token = stop;
        if (row->facts["state"] == "not-built") {
            Listing listing(input->revision, input->image.get());
            rendered->target = diff::project_symbol_input(input->revision, *input->image, listing,
                utf8(row->facts["symbol_id"].toString()), {}, &control, true);
            rendered->base.storage = rendered->target.storage;
            rendered->result = diff::compare(rendered->target, rendered->base, {}, &control);
        } else if (row->comparison.valid()) *rendered = row->comparison.render(full, 8192, &control);
        else {
            rendered->base = diff::read_rebuilt_symbol(*row->object, static_cast<std::size_t>(row->facts["base_symbol_index"].toInteger()), &control);
            rendered->target.storage = rendered->base.storage;
            rendered->result = diff::compare(rendered->target, rendered->base, {}, &control);
        }
        *scores = known ? known : ProjectScores::object_scores(*row);
        input->input = std::make_shared<const diff::SymbolInput>(rendered->target);
    }, [self, row, input, rendered, request, names, reason, scores, use_previous_object, last, stamp, memo_key](std::exception_ptr error, auto) {
        if (self && !error && *scores)
            self->row_scores_memo_ = {row->frame, row->object, memo_key, *scores};
        if (!self || request != self->request_ || self->session_.busy()) return;
        if (!last && (input->generation != self->session_.info().generation || input->epoch != self->session_.revision_epoch())) {
            // The mapping changed while this was drawn: compare the open row against the new mapping.
            QTimer::singleShot(0, self, [self, request] { if (self && request == self->request_) self->refresh_project_row(); });
            return;
        }
        // A quick comparison of the same function is newer than the last one of its row.
        if (last && self->provisional_shown_) return;
        if (error) { self->show_failure(error); return; }
        if (!row->object_stamp_matches()) {
            self->object_changed_ = true;
            if (!use_previous_object) {
                self->drop_held_rows();
                self->set_status("This object changed. Compare your objects again.", true);
                self->actions(); return;
            }
        }
        self->displayed_project_row_ = row;
        self->object_problem_.clear();
        self->capture_ = *input;
        if (row->comparison.valid() && row->facts["strict_percent"].isDouble()) {
            auto local_scores = std::make_shared<UnitSymbolScores>(**scores);
            local_scores->by_name[row->facts["name"].toString()].strict = diff::strict_score(rendered->result, false);
            *scores = std::move(local_scores);
        }
        self->object_scores_ = *scores; self->symbol_delegate_->set_show_scores(true);
        self->result_ = std::make_shared<const diff::Result>(std::move(rendered->result));
        self->base_input_ = std::make_shared<const diff::SymbolInput>(std::move(rendered->base));
        self->record_comparison_ = rendered->records ? std::make_shared<const diff::DataRecordComparison>(std::move(*rendered->records)) : nullptr;
        self->record_selected_ = rendered->record_selected;
        self->displayed_full_allocation_ = !rendered->record_selected;
        self->displayed_base_symbol_ = self->base_symbol_; self->displayed_request_ = request;
        self->one_side_ = row->facts["state"] == "not-built" ? OneSide::OriginalOnly :
            row->comparison.valid() && row->facts["strict_percent"].isDouble() ? OneSide::None : OneSide::RebuiltOnly; self->mask_binding_.reset();
        // Name proposals are planned after the rows are on screen.
        self->name_proposals_.reset(); self->view_->set_name_warning({});
        if (!last) {
            self->provisional_shown_ = false;
            self->status_->setProperty("provisional", false);
        }
        if (!last || !self->compared_at_.isValid()) self->compared_at_ = QTime::currentTime();
        const auto revision = input->source == DiffTargetSource::Saved ? "saved snapshot " + text(input->revision.digest()).left(12)
            : self->session_.info().dirty ? QString("Mapping has unsaved changes") : QString("Mapping saved");
        const auto score = row->comparison.valid() ? content_score(*self->result_) : QString{};
        if (self->compared_symbol_ != self->capture_.input->name) self->score_change_.clear();
        else if (self->base_rebuilt_) self->score_change_ = score == self->compared_score_ ? "unchanged by the build" : "(was " + self->compared_score_ + ")";
        else if (score != self->compared_score_) self->score_change_.clear();
        self->compared_symbol_ = self->capture_.input->name; self->compared_score_ = score; self->base_rebuilt_ = false;
        self->comparison_summary_ = revision + observed_summary(self->capture_.input.get());
        self->comparison_status_ = text(self->capture_.input->name) + " ↔ " + text(self->base_input_->name) + " · " + revision +
            QString(" · %1 strict · %2 code-only").arg(content_score(*self->result_), content_score(*self->result_, true)) + mask_summary(diff::scored_result(*self->result_), nullptr) + padding_summary(*self->result_)
            + observed_summary(self->capture_.input.get());
        if (const auto effective = diff::strict_score(*self->result_); self->result_->masked && effective)
            self->comparison_status_ += QString(" \u00b7 %1% effective strict (%2 unmasked strict)")
                .arg(text(diff::format_percent(*effective)), content_score(*self->result_));
        if (!row->facts["strict_percent"].isDouble())
            self->comparison_status_ = row->facts["state"] == "not-built" ? QString("No pair. Not in any object.") :
                "No pair. " + self->rebuilt_only_reason(row->facts["name"].toString(), self->opened_unit_);
        self->status_->setToolTip("Pairing rule: " + row->facts["pairing_rule"].toString());
        self->install_comparison_rows(); self->view_->select_first_row(); self->update_comparison_status();
        self->fill_symbols(); self->update_build_context();
        self->explain_->setPlainText(diff_row_legend);
        self->actions(); self->update_data_view();
        if (last) {
            // The last comparison of an out-of-date row: shown, but not offered for edits.
            self->set_status(last->text, last->out_of_date, Failure::None, last->working);
            self->update_add_to_module();
            self->actions();
            return;
        }
        self->setProperty("projectRowFacts",QVariant::fromValue(row->facts));
        self->update_add_to_module();
        if (!row->comparison.valid() || self->reads_suspended_) {
            emit self->projectRowPresented(row->facts,{});
            emit self->namesPlanned();
            return;
        }
        if (!self->name_runner_)
            self->name_runner_ = std::make_unique<LatestTaskRunner>("diff-name-review", QThread::LowPriority);
        auto review_input = std::make_shared<DiffTargetCapture>(self->capture_);
        auto result = std::make_shared<std::shared_ptr<const diff::Result>>(self->result_);
        auto rhs = std::make_shared<std::shared_ptr<const diff::SymbolInput>>(self->base_input_);
        self->name_runner_->submit(
            [review_input, row, stamp, result, rhs, names, reason](std::stop_token stop) {
                NativeTaskControl control{stop};
                plan_comparison_names(review_input, row->object, native_path(row->path), stamp, row->comparison.options(), result,
                                      rhs, names, reason, {}, {}, control, utf8(row->facts["member_identity"].toString()));
            },
            [self, result, names, reason](std::exception_ptr error, auto) {
                // The names belong to the comparison they were planned for, while it is still the one shown.
                if (!self || self->result_ != *result || !self->current())
                    return;
                if (error) {
                    try { std::rethrow_exception(error); }
                    catch (const std::exception& failure) { self->view_->set_name_warning(text(failure.what())); }
                } else {
                    self->name_proposals_ = *names;
                    self->view_->set_name_warning(text(*reason));
                    self->actions();
                }
                emit self->namesPlanned();
            });
        // Told after the names are asked for, so an action that needs them waits for them.
        emit self->projectRowPresented(row->facts,{});
    });
}
namespace {
void compare_directly(DirectComparison& job, NativeTaskControl& control)
{
    const auto& base = job.base;
    const auto& input = job.input;
    const auto& selected_base = job.selected_base;
    const auto& report_rule = job.report_rule;
    const auto& compare_options = job.compare_options;
    const auto& mask_override = job.mask_override;
    const auto& archive = job.archive;
    const auto& object_path = job.object_path;
    if(input->replicas)input->replicas=std::make_shared<const diff::ReplicaDiscovery>(
        diff::bind_replica_declarations(*input->replicas,*base,&control));
    // A compiler's number says nothing about which definition this is, so what refers to it decides, as in the report.
    std::shared_ptr<const UnitSymbolScores> links;
    if(!archive && input->image && diff::paired_by_links(input->input->name, diff::function_symbol(input->revision,input->input->native_symbol)?SymbolKind::Function:SymbolKind::Data)) {
        links = job.known_links;
        if(!links) {
            auto narrow=std::make_shared<UnitSymbolScores>();
            bool complete=false;
            const auto outcomes=diff::selected_numbered_links(input->revision,*input->image,*base,*input->input,compare_options,&control,mask_override,&complete);
            std::unordered_set<StableId> assigned;
            for(const auto& outcome:outcomes) {
                if(outcome.paired || outcome.state=="conflict")continue;
                const ProjectSymbol* chosen=nullptr;
                for(const auto& symbol:input->revision.symbols())if(symbol.rva && symbol.rva->value==outcome.rva
                    && diff::paired_by_links(symbol.name,symbol.kind) && diff::same_numbered_scope(symbol.name,outcome.name)
                    && !assigned.contains(symbol.id)) {
                    if(!chosen || symbol.name==outcome.name)chosen=&symbol;
                    narrow->rebuilt_names.try_emplace(symbol.name,outcome.name);
                }
                if(chosen){assigned.insert(chosen->id);narrow->linked.insert(text(outcome.name),text(chosen->id));}
            }
            if(!complete) { links=job.score_memo->get();job.full_scores=links; }
            else links=std::move(narrow);
        }
    }
    std::optional<std::size_t> linked;
    bool number_taken=false;
    if(links) {
        const auto id=text(diff::selection_id(*input->input));
        const auto own=text(input->input->name);
        for(auto at=links->linked.cbegin();at!=links->linked.cend();++at) {
            if(*at==id) {
                for(std::size_t n=0;n<base->symbols().size();++n)
                    if(text(base->symbols()[n].name)==at.key() && !base->symbols()[n].section_symbol && base->symbols()[n].location==diff::Location::Defined) { linked=n;break; }
            } else if(at.key()==own) number_taken=true;
        }
        auto spelled=*input->input;
        diff::apply_numbered_names(spelled,links->rebuilt_names);
        input->input=std::make_shared<const diff::SymbolInput>(std::move(spelled));
    }
    // A chosen symbol is paired by the rule the object's scores used, and otherwise by the choice alone.
    // A compiler's number alone says nothing about which symbol it is, as the report says too.
    const auto chosen=[&](std::size_t index) {
        if(linked==index)return diff::SymbolPair{index,diff::PairingRule::Link};
        if(report_rule && !(*report_rule==diff::PairingRule::Exact && (number_taken || diff::bare_numbered_name(input->input->name))))
            return diff::SymbolPair{index,*report_rule};
        return diff::SymbolPair{index,diff::PairingRule::Explicit};
    };
    diff::SymbolPair pair;
    // The page read the object before it knew the mapping.
    const auto object = diff::object_for(*base, input->revision.toolchain(), &control);
    try {
        if(links && !linked && !selected_base) {
            const auto unit=ProjectScores::unit(input->revision,*input->input);
            const auto identity=diff::pair_id(*input->input);
            const bool saved=std::ranges::any_of(input->revision.diff_configuration().pairs(),[&](const auto& value){return value.unit==unit&&value.target==identity;});
            if(!saved)throw diff::MissingRebuiltDefinition("The full report has no reference-based pair for this numbered definition");
        }
        std::optional<diff::SymbolPair> canonical;
        if (!selected_base && !links && !archive && input->image && !diff::bare_numbered_name(input->input->name)) {
            canonical = diff::image_symbol_pair(input->revision, object, *input->input, object_path, &control);
            if (!canonical) throw diff::MissingRebuiltDefinition("The image result has no pair for this original symbol");
        }
        pair = canonical ? *canonical : selected_base ? chosen(*selected_base)
            : linked ? diff::SymbolPair{*linked,diff::PairingRule::Link}
            : diff::select_base_pair(object, input->revision, *input->input, {}, &control);
    } catch (const diff::MissingRebuiltDefinition&) {
        // Not written yet, most likely: the original's side is still worth seeing.
        diff::SymbolInput nothing; nothing.storage = input->input->storage;
        job.result = std::make_shared<const diff::Result>(diff::compare(*input->input, nothing, compare_options, &control));
        job.base_input = std::make_shared<const diff::SymbolInput>(std::move(nothing));
        job.missing_base = true;
        return;
    }
    job.actual_base=pair.index;
    auto rhs = diff::read_paired_rebuilt_symbol(object, pair.index, *input->input, &control);
    diff::annotate_generated_symbol(rhs,input->revision.toolchain(),&control);
    rhs.pairing_rule = pair.rule;
    rhs.annotations.push_back("Pairing rule: " + std::string(diff::pairing_rule_label(pair.rule)));
    diff::resolve_reference_addresses(rhs, input->revision, &control, diff::reference_unit(input->revision, *input->input));
    {
        // Either side may lose fill; the target is replaced only when it did, or gained a note on why not.
        auto trimmed=*input->input;
        const auto before=trimmed.size;
        const bool function=diff::function_symbol(input->revision,input->input->native_symbol);
        const bool provisional=diff::trim_fill(trimmed,rhs,function,input->revision.toolchain(),&control);
        if(input->image)diff::match_unnamed_data(trimmed,rhs,object,*input->image,input->revision.toolchain(),&control);
        diff::match_repeated_bases(trimmed,rhs,object,pair.index,input->image.get(),input->revision.toolchain(),&control);
        if(provisional || trimmed.size!=before || !trimmed.unnamed_matches.empty() || trimmed.repeated_base_flag
            || trimmed.annotations.size()!=input->input->annotations.size())
            input->input=std::make_shared<const diff::SymbolInput>(std::move(trimmed));
    }
    if(pair.rule==diff::PairingRule::Link)diff::settle_linked_extent(*input->input,rhs);
    job.base_input = std::make_shared<const diff::SymbolInput>(std::move(rhs));
    auto bound_options=compare_options;
    bound_options.toolchain=input->revision.toolchain();
    auto captured=std::make_shared<diff::ProjectMaskBinding>(diff::bind_project_masks(bound_options,input->revision,
        input->image.get(),*base,pair.index,*input->input,*job.base_input,mask_override,&control,archive.get(),job.member));
    if (auto labels = diff::code_label_inputs(input->revision, *base, pair.index, *input->input, *job.base_input, &control, bound_options)) {
        input->input = std::make_shared<const diff::SymbolInput>(std::move(labels->original));
        job.base_input = std::make_shared<const diff::SymbolInput>(std::move(labels->rebuilt));
    }
    const auto scopes = diff::DataRecordPair::capture(*input->input, *job.base_input, input->revision.toolchain(), &control);
    if (scopes) {
        auto model = std::make_shared<const diff::DataRecordComparison>(diff::compare_data_record_pair(*scopes, bound_options, &control));
        captured->usefulness = diff::assess_project_masks(*captured, model->allocation, &control);
        if (compare_options.analyze_data_padding && scopes->record_view_available()) {
            input->input = std::make_shared<const diff::SymbolInput>(scopes->target().record_input(&control));
            job.base_input = std::make_shared<const diff::SymbolInput>(scopes->base().record_input(&control));
            job.result = std::shared_ptr<const diff::Result>(model, &model->record);
        } else {
            job.result = std::shared_ptr<const diff::Result>(model, &model->allocation);
        }
        job.records = std::move(model);
    } else {
        job.result = std::make_shared<const diff::Result>(diff::compare(*input->input, *job.base_input, bound_options, &control));
        captured->usefulness = diff::assess_project_masks(*captured, *job.result, &control);
    }
    job.binding=std::move(captured);
}
} // namespace
void SymbolPage::refresh()
{
    if (project_row_) { refresh_project_row(); return; }
    if (pdb_failed_ && (pdb_override_ || package_source())) {
        set_status(base_problem_, base_problem_out_of_date_, base_failure_);
        actions();
        return;
    }
    if (reads_suspended_ || (build_active_ && (package_source() || !base_ || loading_))) {
        if (reads_suspended_) {
            refresh_on_focus_ = true;
            if (!current()) set_status("This refreshes when you come back to diffzilla.", true);
        }
        actions();
        return;
    }
    // An active build excludes output IO, not comparison of retained bytes.
    // Do not resolve or change configured inputs until that build has drained.
    if (package_source()) { refresh_package(); return; }
    if (!loading_ && explicit_base_ && !base_ && pdb_override_) {
        set_status(base_problem_.isEmpty() ? "Choose your object." : base_problem_, !base_problem_.isEmpty() && base_problem_out_of_date_,
            base_problem_.isEmpty() ? Failure::None : base_failure_);
        actions();
        return;
    }
    if (loading_ || selector_.empty() || session_.busy()) { actions(); return; }
    const auto request = ++request_;
    const bool remember = std::exchange(remember_pair_after_compare_, false);
    const auto base = base_; const auto selected_base = base_symbol_;
    const auto archive=archive_;const auto member=archive_member_;
    QPointer<SymbolPage> self(this);
    set_working_status("Reading the mapping…"); actions();
    session_.read_diff_target(selector_, module_, [self, request, base, selected_base,archive,member,remember](DiffTargetCapture capture) {
        if (!self || request != self->request_) return;
        if (!capture.input) {
            if (capture.not_mapped && base && selected_base) { self->show_rebuilt_only(*selected_base, capture.toolchain); return; }
            if (self->showing_another_selection()) self->clear_comparison();
            self->show_failure(capture.problem, capture.problem_kind == DiffTargetCapture::ProblemKind::ReplicatedUnavailable
                ? Failure::Replicated : Failure::Comparison);
            self->actions();
            return;
        }
        if (!self->comparison_unit_.empty()) {
            const bool unchanged_text = utf8(self->unit_filter_->text()) == self->comparison_unit_;
            self->comparison_unit_ = capture.input->native_unit; self->unit_is_id_ = true;
            if (unchanged_text) self->unit_filter_->setText(text(self->comparison_unit_));
        }
        const auto& config = capture.revision.diff_configuration();
        if (!self->have_preferences_ || self->preferences_configuration_ != config) {
            const auto& p = config.preferences();
            for (auto [box, checked] : {std::pair{self->names_, p.name}, {self->addresses_, p.mapped_address},
                {self->values_, p.data_value}, {self->addends_, p.addend}, {self->storage_, p.storage},
                {self->types_, p.type}, {self->externs_, p.relax_externals}}) {
                const QSignalBlocker blocked(box); box->setChecked(checked);
            }
            {const QSignalBlocker blocked(self->padding_policy_);
             self->padding_policy_->setCurrentIndex(self->padding_policy_->findData(static_cast<int>(diff::parse_padding_policy(p.padding))));}
            self->preferences_configuration_ = config; self->have_preferences_ = true;
        }
        self->selector_ = std::string(diff::selection_id(*capture.input)); self->selector_is_id_ = true;
        const auto unit = ProjectScores::unit(capture.revision, *capture.input);
        if (remember && unit.empty()) {
            self->set_status("No pair. Add this mapped symbol to a module before saving a pair.");
            self->report_problem("This mapped symbol has no module. Add it to a module before saving a pair or a mask.");
            self->actions(); return;
        }
        const auto resolved_unit = resolve_comparison_unit(capture.revision, unit);
        if (capture.source == DiffTargetSource::Applied && capture.generation == self->session_.info().generation) {
            self->build_unit_id_ = unit; self->build_unit_object_ = resolved_unit.object_path; self->build_unit_name_ = resolved_unit.name;
            self->build_unit_generation_ = capture.generation;
            self->build_unit_selection_ = self->selector_; self->build_unit_scope_ = self->comparison_unit_;
        } else self->build_unit_id_.clear();
        self->update_build_context();
        std::optional<QString> default_pdb;
        if (!blocked_network_paths(capture.revision.diff_configuration(), QString::fromStdU16String(capture.revision.root().u16string())).isEmpty()) {
            self->set_status("Network path from the settings file. Open settings and press Use it.");
            self->settings_hint_ = true;
            self->actions();
            return;
        }
        if (!self->build_active_ && !self->pdb_override_) {
            const auto configured = diff::configured_type_pdb_path(capture.revision, unit);
            default_pdb = configured ? QString::fromStdU16String(configured->u16string()) : QString{};
        }
        std::optional<QString> configured_object;
        if (!self->build_active_ && !self->explicit_base_) {
            const auto configured = diff::configured_object_path(capture.revision, unit);
            if (!configured) {
                self->set_status(
                    QStringLiteral("No objects folder is set, so %1 cannot be found. Choose the object with "
                                   "Your object…, or open Settings and choose the objects folder.")
                        .arg(text(resolved_unit.object_path)),
                    true);
                self->actions();
                return;
            }
            configured_object = QString::fromStdU16String(configured->u16string());
        }
        const bool changed_pdb = default_pdb && (*default_pdb != self->pdb_path_ || self->pdb_default_refresh_);
        const bool changed_object = configured_object && *configured_object != self->path_;
        if (self->pdb_failed_ && !changed_pdb && !changed_object) {
            self->set_status(self->base_problem_, self->base_problem_out_of_date_, self->base_failure_);
            self->actions();
            return;
        }
        if (configured_object && (changed_object || !base)) {
            if (default_pdb) {
                self->pdb_path_ = *default_pdb;
                self->pdb_default_refresh_ = false;
            }
            self->path_ = *configured_object; self->opened_unit_.clear();
            self->file_->setText(*configured_object);
            self->load_base();
            return;
        }
        if (changed_pdb) {
            self->pdb_default_refresh_ = false;
            self->apply_type_pdb(*default_pdb);
            return;
        }
        if (!base) {
            self->set_status(self->base_problem_.isEmpty() ? "Choose your object." : self->base_problem_, !self->base_problem_.isEmpty() && self->base_problem_out_of_date_,
                self->base_problem_.isEmpty() ? Failure::None : self->base_failure_);
            self->actions();
            return;
        }
        const auto compare_options = self->options();
        // Links this object was already read for, and otherwise where to read them.
        const auto known_links = self->object_scores_ && self->object_scores_base_ == base && self->object_scores_generation_ == capture.generation
            && self->object_scores_result_key_ == self->object_score_key(capture)
            ? self->object_scores_ : std::shared_ptr<const UnitSymbolScores>{};
        const auto object_path = native_path(self->path_);
        // What the object's own scores paired the chosen symbol with, and by which rule. A choice then needs no pairing work.
        std::optional<diff::PairingRule> report_rule;
        if (known_links && selected_base && *selected_base < base->symbols().size()) {
            const auto name = text(base->symbols()[*selected_base].name);
            const auto id = text(diff::selection_id(*capture.input));
            for (const auto* pairs : {&known_links->renamed, &known_links->named})
                if (const auto found = pairs->constFind(name); found != pairs->cend() && found->symbol_id == id && found->symbol_index == selected_base)
                    report_rule = pairing_rule_named(utf8(found->rule));
        }
        const auto input = std::make_shared<DiffTargetCapture>(std::move(capture));
        auto names=std::make_shared<std::shared_ptr<const diff::NameProposalPlan>>();
        auto name_reason=std::make_shared<std::string>();
        const auto captured_stamp=self->base_stamp_[0];
        const auto score_key=self->object_score_key(*input);
        auto job = std::make_shared<DirectComparison>();
        job->base = base; job->selected_base = selected_base; job->report_rule = report_rule; job->input = input;
        job->mask_override = self->ignore_masks_->isChecked() ? std::optional{false} : std::optional<bool>{};
        job->compare_options = compare_options; job->archive = archive; job->member = member;
        job->known_links = known_links; job->object_path = object_path; job->score_memo = self->object_score_task(*input);
        self->runner_->submit([job](std::stop_token stop) {
            NativeTaskControl control; control.stop_token = stop;
            compare_directly(*job, control);
        }, [self, request, input, job, compare_options,
            names, name_reason, score_key, remember, base, object_path, captured_stamp, archive, member]
            (std::exception_ptr error, auto) {
            const auto result = std::make_shared<std::shared_ptr<const diff::Result>>(job->result);
            const auto base_input = std::make_shared<std::shared_ptr<const diff::SymbolInput>>(job->base_input);
            const auto binding = &job->binding;
            const auto records = &job->records;
            const auto actual_base = &job->actual_base;
            const auto missing_base = &job->missing_base;
            const auto full_scores = &job->full_scores;
            if (!self || request != self->request_) return;
            if (self->session_.busy() || input->generation != self->session_.info().generation || self->root_ != self->session_.info().root) return;
            if (error) {
                if (self->showing_another_selection()) self->clear_comparison();
                self->show_failure(error);
                if(input->replicas) {
                    QStringList hints;for(const auto& hint:diff::replica_descriptions(*input->replicas))hints.push_back(text(hint));
                    self->explain_->setPlainText(hints.join('\n'));
                }
                self->actions(); return;
            }
            const bool same_selection=self->capture_.input && diff::selection_id(*self->capture_.input)==diff::selection_id(*input->input);
            self->name_proposals_.reset();
            if (!same_selection) {
                self->view_->set_name_apply_warning({});
                self->view_->set_name_warning({});
            }
            self->provisional_shown_ = false; self->status_->setProperty("provisional", false);
            self->compared_at_ = QTime::currentTime();
            self->capture_ = std::move(*input); self->result_ = *result; self->base_input_ = *base_input; self->mask_binding_=*binding;
            self->one_side_ = *missing_base ? OneSide::OriginalOnly : OneSide::None;
            self->displayed_base_symbol_ = *missing_base ? std::nullopt : std::optional(*actual_base);
            self->show_type_hint();
            self->record_comparison_ = *records;
            self->record_selected_ = compare_options.analyze_data_padding && *records && (*records)->inputs.record_view_available();
            self->displayed_full_allocation_ = !compare_options.analyze_data_padding;
            self->displayed_request_ = request; if(!same_selection)self->view_->reset_selection(); self->install_comparison_rows();
            if(*full_scores) {
                const bool changed=self->object_scores_!=*full_scores || self->object_scores_result_key_!=score_key || self->object_scores_base_!=self->base_;
                self->object_scores_=*full_scores;self->object_scores_base_=self->base_;
                self->object_scores_generation_=self->capture_.generation;self->object_scores_result_key_=score_key;
                if(changed){self->symbol_delegate_->set_show_scores(true);self->fill_symbols();}
            }
            const auto& r = diff::scored_result(*self->result_);

            const bool saved = self->capture_.source == DiffTargetSource::Saved;
            const auto revision = saved ? "saved snapshot " + text(self->capture_.revision.digest()).left(12)
                : self->session_.info().dirty ? QString("Mapping has unsaved changes") : QString("Mapping saved");
            const auto occurrence = (self->capture_.input->native_emission.empty() ? QString{}
                : " · emission " + text(self->capture_.input->native_emission).left(96))
                + (self->capture_.input->native_unit.empty() ? QString{} : " · object " + text(self->capture_.input->native_unit).left(96));
            const auto score_text = *missing_base ? QString{} : content_score(*self->result_);
            if (self->capture_.input->name != self->compared_symbol_ || *missing_base) self->score_change_.clear();
            else if (self->base_rebuilt_) self->score_change_ = score_text == self->compared_score_ ? QString("unchanged by the build") : "(was " + self->compared_score_ + ")";
            // A mapping edit, other criteria or masks changed the score: what the build did no longer explains it.
            else if (score_text != self->compared_score_) self->score_change_.clear();
            self->base_rebuilt_ = false; self->compared_symbol_ = self->capture_.input->name; self->compared_score_ = score_text;
            self->comparison_summary_ = revision + (r.established_causes ? QString(" · %1 mapping causes").arg(r.established_causes) : QString{})
                + observed_summary(self->capture_.input.get()) + padding_summary(*self->result_);
            self->comparison_status_ = *missing_base ? QString("%1 does not define %2. Module %3 owns it; it may be in another object.")
                                                           .arg(self->object_label(), text(self->capture_.input->name).left(256), self->module_name())
                                                     : text(self->capture_.input->name).left(256) + " ↔ " + text(self->base_input_->name).left(256) + occurrence
                + QString(" · %1 · %2 strict · %3 code-only · %4 mapping causes%5%6%7")
                    .arg(revision).arg(content_score(*self->result_)).arg(content_score(*self->result_,true)).arg(r.established_causes)
                    .arg(r.bytes_match_size_unknown ? " · bytes match (size unknown)" : r.extent_confirmed ? "" : " · size unconfirmed").arg(r.complete ? "" : " · comparison unfinished")
                    .arg(r.placement_matches ? "" : " · section differs") + mask_summary(r,self->mask_binding_.get())+padding_summary(*self->result_)
                +(self->capture_.compiler_patch_set_sha256.empty()?QString{}:QString(" | compiler preimages"));
            self->update_comparison_status();
            self->explain_->setPlainText(saved
                ? "Read-only saved snapshot. Repair/default/pair actions are disabled. Undo/Redo and Save still affect the current project draft."
                : "Comparing the applied draft. Unapplied inspector text is not included.\nM marks an arithmetic-compatible mapping cause; every edit still needs review.");
            self->explain_->appendPlainText(diff_row_legend);
            if(self->capture_.replicas)for(const auto& hint:diff::replica_descriptions(*self->capture_.replicas))
                self->explain_->appendPlainText(text(hint));
            const auto group_note=replicated_note(self->capture_.replicated.get());
            if(!group_note.isEmpty())self->explain_->appendPlainText(group_note);
            const auto masks=mask_details(self->mask_binding_.get());if(!masks.isEmpty())self->explain_->appendPlainText(masks);
            if(const auto row=self->view_->selection().row();row>=0 && row<self->view_->row_count())
                for(const auto& cause:self->view_->projected_rows()[static_cast<std::size_t>(row)].causes)self->explain_->appendPlainText(text(cause));
            for (const auto& diagnostic : r.diagnostics) self->explain_->appendPlainText(symbol_detail_text(diagnostic));
            for (const auto& annotation : r.annotations) self->explain_->appendPlainText(symbol_detail_text(annotation));
            self->status_->setToolTip(pairing_rule_tip(*self->base_input_));
            self->actions(); self->update_data_view();
            if(diff::bare_numbered_name(self->capture_.input->name))QTimer::singleShot(300, self, [self,score_key] {
                if (self && score_key==self->scores_task_key_)self->update_object_scores();
            });
            else self->update_object_scores();
            if (!*missing_base && !self->reads_suspended_) {
                if (!self->name_runner_)
                    self->name_runner_ = std::make_unique<LatestTaskRunner>("diff-name-review", QThread::LowPriority);
                auto review_input = std::make_shared<DiffTargetCapture>(self->capture_);
                self->name_runner_->submit(
                    [review_input, base, object_path, captured_stamp, compare_options, result, base_input, names,
                     name_reason, archive, member](std::stop_token stop) {
                        NativeTaskControl control{stop};
                        plan_comparison_names(review_input, base, object_path, captured_stamp, compare_options,
                                              result, base_input, names, name_reason, archive, member, control);
                    },
                    [self, request, names, name_reason](std::exception_ptr error, auto) {
                        if (!self || self->request_ != request || !self->current())
                            return;
                        if (error) {
                            try { std::rethrow_exception(error); }
                            catch (const std::exception& failure) { self->view_->set_name_warning(text(failure.what())); }
                            return;
                        }
                        self->name_proposals_ = *names;
                        self->view_->set_name_warning(text(*name_reason));
                        self->actions();
                    });
            }
            if (remember) self->remember_pair();
        });
    }, selector_is_id_, static_cast<DiffTargetSource>(view_->source()), comparison_unit_, unit_is_id_);
}
void SymbolPage::review_replicated_group()
{
    const auto group=capture_.replicated?capture_.replicated->group:StableId{};
    if(replicated_dialog_) { replicated_dialog_->select_group(group); replicated_dialog_->raise(); replicated_dialog_->activateWindow(); return; }
    auto* dialog=new ReplicatedReviewDialog(session_,group,this);
    dialog->setAttribute(Qt::WA_DeleteOnClose); replicated_dialog_=dialog; dialog->show();
}
bool SymbolPage::showing_another_selection() const
{
    if (!capture_.input) return result_ != nullptr;
    if (selector_is_id_) return selector_ != diff::selection_id(*capture_.input);
    return selector_ != capture_.input->name && (!base_input_ || selector_ != base_input_->name);
}
void SymbolPage::drop_held_rows()
{
    if (held_rows_)
        clear_comparison();
}
void SymbolPage::clear_comparison()
{
    held_rows_ = false; object_problem_.clear();
    displayed_project_row_.reset();
    provisional_shown_ = false; status_->setProperty("provisional", false); compared_at_ = {};
    ++provisional_request_;
    if (provisional_runner_) provisional_runner_->cancel();
    result_.reset(); record_comparison_.reset(); base_input_.reset(); mask_binding_.reset(); name_proposals_.reset();
    view_->set_name_fix(-1,{},false); release_name_fix_room();
    capture_ = {}; displayed_base_symbol_.reset(); one_side_ = OneSide::None;
    comparison_summary_.clear(); comparison_status_.clear(); score_change_.clear();
    view_->clear();
    explain_->clear();
}
void SymbolPage::show_rebuilt_only(std::size_t symbol, std::string toolchain)
{
    // Nothing in the mapping to compare it with, which is worth saying plainly: this is no failure.
    const auto request = request_;
    const auto base = base_;
    auto rhs = std::make_shared<std::shared_ptr<const diff::SymbolInput>>();
    auto left = std::make_shared<std::shared_ptr<const diff::SymbolInput>>();
    auto compared = std::make_shared<std::shared_ptr<const diff::Result>>();
    const auto compare_options = options();
    QPointer<SymbolPage> self(this);
    const auto reason = rebuilt_only_reason(text(base_->symbols()[symbol].name), open_unit_id());
    runner_->submit([base, symbol, rhs, left, compared, compare_options, toolchain = std::move(toolchain)](std::stop_token stop) {
        NativeTaskControl control; control.stop_token = stop;
        auto input = diff::read_rebuilt_symbol(diff::object_for(*base, toolchain, &control), symbol, &control);
        diff::SymbolInput nothing; nothing.storage = input.storage;
        *compared = std::make_shared<const diff::Result>(diff::compare(nothing, input, compare_options, &control));
        *left = std::make_shared<const diff::SymbolInput>(std::move(nothing));
        *rhs = std::make_shared<const diff::SymbolInput>(std::move(input));
    }, [self, request, symbol, rhs, left, compared, reason](std::exception_ptr error, auto) {
        if (!self || request != self->request_) return;
        self->clear_comparison();
        if (error) {
            self->show_failure(error);
            self->actions();
            return;
        }
        self->one_side_ = OneSide::RebuiltOnly;
        self->capture_.input = *left; self->capture_.source = static_cast<DiffTargetSource>(self->view_->source());
        self->base_input_ = *rhs; self->result_ = *compared; self->displayed_base_symbol_ = symbol;
        self->install_comparison_rows();
        self->set_status("No pair. " + reason, false);
        self->actions();
    });
}
void SymbolPage::remember_preferences()
{
    if (!editable()) return;
    try {
        auto p = capture_.revision.diff_configuration().preferences();
        const auto c = options().criteria;
        p.name = c.name; p.mapped_address = c.mapped_address; p.data_value = c.data_value;
        p.addend = c.addend; p.storage = c.storage; p.type = c.type; p.relax_externals = c.relax_externals;
        p.padding=std::string(diff::padding_policy_name(options().padding));
        session_.update_diff_configuration(with_diff_preferences(capture_.revision.diff_configuration(), p), capture_.generation);
    } catch (const std::exception& error) { QMessageBox::warning(this, "Diff defaults", text(error.what())); }
}
void SymbolPage::edit_mask(DiffMask initial)
{
    if(!editable())return;
    QPointer<SymbolPage> self(this);const auto generation=capture_.generation,request=displayed_request_;
    QPointer<DiffMaskEditor> editor=new DiffMaskEditor(capture_.revision.diff_configuration(),std::move(initial),this,capture_.revision);
    const auto outcome=editor->exec();const auto prepared=editor?editor->configuration():std::optional<DiffConfiguration>{};
    if(editor)editor->deleteLater();
    if(!self || outcome!=QDialog::Accepted || !prepared)return;
    if(!editable() || capture_.generation!=generation || displayed_request_!=request) {
        report_problem("Mask edit discarded because the comparison changed. Refresh and review the range again.");return;
    }
    session_.update_diff_configuration(*prepared,generation);
}
void SymbolPage::mask_bytes()
{
    if(!editable())return;
    if (ProjectScores::unit(capture_.revision, *capture_.input).empty()) {
        report_problem("This mapped symbol has no module. Add it to a module before saving a pair or a mask."); return;
    }
    const auto index=view_->selection();if(!index.isValid() || index.row()<0 || index.row()>=view_->row_count())return;
    const auto& row=view_->projected_rows()[static_cast<std::size_t>(index.row())];const auto side=index.column();
    const auto* line=side_line(row,side);const auto* input=side?base_input_.get():capture_.input.get();
    if(!line || !input || !line->length || line->offset>input->bytes.size() || line->length>input->bytes.size()-line->offset)return;
    DiffMask mask;mask.image_sha256=capture_.revision.image().sha256;mask.unit=ProjectScores::unit(capture_.revision,*capture_.input);
    mask.symbol=std::string(diff::selection_id(*capture_.input));mask.offset=line->offset;mask.size=line->length;
    mask.side=side?DiffMaskSide::Base:DiffMaskSide::Target;
    const auto* counterpart=side_line(row,side?0:1);const auto* other=side?capture_.input.get():base_input_.get();
    if(counterpart && other && counterpart->length==line->length && counterpart->offset<=other->bytes.size()
        && counterpart->length<=other->bytes.size()-counterpart->offset) {
        unsigned first=line->length,last=0;
        for(unsigned n=0;n<line->length;++n)if(input->bytes[line->offset+n]!=other->bytes[counterpart->offset+n]){first=std::min(first,n);last=n;}
        if(first<line->length){mask.offset+=first;mask.size=last-first+1;}
    }
    edit_mask(std::move(mask));
}
void SymbolPage::manage_masks()
{
    if(!editable())return;
    QPointer<SymbolPage> self(this);const auto generation=capture_.generation,request=displayed_request_;
    const auto configuration=capture_.revision.diff_configuration();
    QPointer<DiffMaskPicker> picker=new DiffMaskPicker(configuration,this,capture_.revision);
    const auto outcome=picker->exec();const auto id=picker?picker->selected():StableId{};const bool remove=picker&&picker->removal();
    if(picker)picker->deleteLater();
    if(!self || outcome!=QDialog::Accepted || id.empty())return;
    if(!editable() || capture_.generation!=generation || displayed_request_!=request) {
        report_problem("Mask selection discarded because the comparison changed. Refresh before editing.");return;
    }
    try {
        if(remove)session_.update_diff_configuration(without_diff_mask(configuration,id),generation);
        else {
            const auto found=std::ranges::find(configuration.masks(),id,&DiffMask::id);
            if(found!=configuration.masks().end())edit_mask(*found);
        }
    } catch(const std::exception& error){QMessageBox::warning(this,"Masks",text(error.what()));}
}
void SymbolPage::pair_definition()
{
    const auto* chosen = symbols_->currentItem();
    if (!base_ || package_source()) return;
    const auto selected = chosen && chosen->data(Qt::UserRole).isValid()
        ? std::optional(static_cast<std::size_t>(chosen->data(Qt::UserRole).toULongLong())) : displayed_base_symbol_;
    if (project_row_ && project_row_->facts["base_symbol_index"].isDouble() &&
        (!selected || project_row_->facts["base_symbol_index"].toInteger(-1) == qint64(*selected)))
        if (auto *workspace = qobject_cast<DiffWorkspace *>(window()))
        {
            workspace->review_pair(project_row_->facts);
            return;
        }
    if (!selected || *selected >= base_->symbols().size())
        return;
    const auto definition = *selected;
    const auto &rebuilt = base_->symbols()[definition];
    const auto kind = rebuilt.function() || (rebuilt.section && base_->sections()[*rebuilt.section].storage == diff::Storage::Code)
        ? SymbolKind::Function : SymbolKind::Data;
    const auto name = rebuilt.name;
    const auto binding = rebuilt.storage_class == 2 || rebuilt.storage_class == 105 ? SymbolBinding::External
                                                                                    : SymbolBinding::Local;
    const ImageContextCapture source{capture_.source, capture_.generation, capture_.epoch, capture_.revision, capture_.image};
    std::optional<PairPickerDialog::Search> search;
    if (source.image && source.revision.valid())
        search.emplace(PairPickerDialog::Search{source.image, source.revision, base_, definition,
            [self = QPointer<SymbolPage>(this)] { return self && !self->reads_suspended_ && !output_reads().building(); }});
    QPointer<SymbolPage> self(this);
    auto showing = displayed_request_;
    QPointer<PairPickerDialog> dialog = new PairPickerDialog(session_, text(name), kind, std::move(search), this,
                                                            false, navigate_);
    dialog->validate = [&, self](PairPickerDialog::Outcome, const PairPickerDialog::Candidate &choice) -> QString {
        if (!self || session_.busy())
            return "A mapping operation is running. Wait for it to finish, then choose again.";
        if (request_ != displayed_request_ || loading_ || capture_.generation != session_.info().generation ||
            capture_.epoch != session_.revision_epoch())
            return "The comparison is updating. Wait for it to finish, then choose again.";
        if (showing == displayed_request_)
            return {};
        if (!base_ || definition >= base_->symbols().size() || base_->symbols()[definition].name != name)
        {
            dialog->update_search({});
            return "The symbol of your object changed in the new comparison. Choose Pair with… on it again.";
        }
        const bool same_target = std::ranges::any_of(capture_.revision.symbols(), [&](const auto &symbol) {
            return symbol.rva == choice.address && (choice.symbol.empty() || symbol.id == choice.symbol);
        });
        if (same_target == choice.symbol.empty())
        {
            dialog->update_search(PairPickerDialog::Search{capture_.image, capture_.revision, base_, definition,
                [self] { return self && !self->reads_suspended_ && !output_reads().building(); }});
            return "The original symbol or address changed. Choose again from the updated mapping.";
        }
        showing = displayed_request_;
        return {};
    };
    const auto edit_for = [&](const auto &choice) {
        ImageReviewEdit edit;
        edit.kind = choice.symbol.empty() ? ImageReviewKind::NameAddress : ImageReviewKind::RenameSymbol;
        edit.rebuilt_name = name;
        edit.symbol = choice.symbol;
        edit.address = choice.address;
        edit.symbol_kind = kind;
        edit.binding = binding;
        edit.input_path = path_;
        if (archive_ && archive_member_) {
            edit.input_member = text(archive_->members()[*archive_member_].identity);
            edit.archive_members = name_review_members(*archive_);
        }
        if (capture_.input)
            edit.unit = ProjectScores::unit(capture_.revision, *capture_.input);
        return edit;
    };
    dialog->review_rename = [&](const auto &choice, auto receive) {
        session_.preview_image_rename(edit_for(choice), {capture_.source, capture_.generation, capture_.epoch,
                                                        capture_.revision, capture_.image}, std::move(receive));
    };
    const auto result = dialog->exec();
    const auto selected_target = dialog && result == QDialog::Accepted ? dialog->candidate() : std::nullopt;
    const auto outcome = dialog ? dialog->outcome() : PairPickerDialog::Pair;
    const bool unchecked = dialog && dialog->unchecked_rename();
    delete dialog.data();
    if (!self || !selected_target)
        return;
    if (outcome != PairPickerDialog::Pair)
    {
        auto edit = edit_for(*selected_target);
        edit.allow_unchecked_rename = unchecked;
        session_.apply_image_review(std::move(edit), {capture_.source, capture_.generation, capture_.epoch,
                                                     capture_.revision, capture_.image});
        return;
    }
    project_row_.reset();
    // The window compares them first, so what the pair stands for is on screen when it is remembered.
    selector_ = selected_target->symbol; selector_is_id_ = true; module_.clear();
    base_symbol_ = definition; target_->setText(text(selector_));
    remember_pair_after_compare_ = true;
    ++request_; runner_->cancel(); view_->cancel(); refresh();
}
void SymbolPage::remember_pair()
{
    if (!mapping_editable() || !base_input_) return;
    try {
        const auto unit = ProjectScores::unit(capture_.revision, *capture_.input);
        if (unit.empty()) {
            report_problem("This mapped symbol has no module. Add it to a module before saving a pair or a mask."); return;
        }
        (void)diff::select_base_symbol(*base_, capture_.revision, *capture_.input, base_input_->name);
        session_.update_diff_configuration(with_diff_pair(capture_.revision.diff_configuration(), unit,
            std::string(diff::pair_id(*capture_.input)), base_input_->name), capture_.generation);
    } catch (const std::exception& error) { QMessageBox::warning(this, "Diff pair", text(error.what())); }
}
bool SymbolPage::current() const
{
    if(loading_||!base_||!base_problem_.isEmpty()||(!object_problem_.isEmpty()&&!package_source()))return false;
    if (package_source()) return result_ && capture_.input && capture_.source == DiffTargetSource::Package
        && request_ == displayed_request_ && !loading_ && !package_loading_ && package_ && package_ == displayed_package_;
    return result_ && capture_.input && request_ == displayed_request_ && !session_.busy()
        && capture_.generation == session_.info().generation && capture_.epoch == session_.revision_epoch() &&
           root_ == session_.info().root
        && capture_.source == static_cast<DiffTargetSource>(view_->source());
}
bool SymbolPage::editable() const
{
    return current() && capture_.source == DiffTargetSource::Applied &&
           (!project_row_ || (!object_changed_ && context_->project_scores()->project_row_actionable(*project_row_)));
}
std::vector<const diff::Reference*> SymbolPage::row_references() const
{
    std::vector<const diff::Reference*> fields;
    if (!current() || !capture_.input->native_member.empty()) return fields;
    const auto index = view_->selection().row();
    if (index < 0 || index >= view_->row_count()) return fields;
    const auto& row = view_->projected_rows()[static_cast<std::size_t>(index)];
    if (!row.target) return fields;
    for (const auto& field : capture_.input->references)
        if (field.offset < std::uint64_t(row.target->offset) + row.target->length
            && std::uint64_t(field.offset) + field.width > row.target->offset)
            fields.push_back(&field);
    return fields;
}

void SymbolPage::actions()
{
    update_type_pdb_label();
    copy_unified_->setEnabled(result_ && view_->row_count() > 0);
    if(ordinary_dialog_ && (!current() || build_active_ || reads_suspended_))
        ordinary_dialog_->invalidate("The mapping, source, selection or build state changed. Close this review and select the inputs again.");
    if(weak_dialog_ && !current())weak_dialog_->invalidate("The comparison changed. Close this review and review the weak declaration again.");
    if(weak_removal_dialog_ && weak_removal_stamp_!=weak_decisions_stamp())
        weak_removal_dialog_->invalidate("The comparison changed. Close this review and choose the inputs again.");
    if(declaration_dialog_ && weak_declaration_stamp_!=weak_declaration_stamp())
        declaration_dialog_->invalidate("The comparison or its object changed. Close this review and choose the inputs again.");
    weak_declaration_button_->setEnabled(session_.info().loaded && session_.info().has_image && !session_.busy()
        && !package_source() && view_->source()==static_cast<int>(DiffTargetSource::Applied)
        && base_ && base_problem_.isEmpty() && !loading_ && !package_loading_ && !build_active_
        && !reads_suspended_ && !weak_declaration_loading_ && object_problem_.isEmpty());
    weak_decisions_button_->setEnabled(session_.info().loaded && !session_.busy() && !package_source()
        && view_->source()==static_cast<int>(DiffTargetSource::Applied)
        && !build_active_ && !reads_suspended_ && !weak_decision_loading_ && object_problem_.isEmpty());
    if(unit_weak_dialog_ && !weak_unit_stamp_.isEmpty() && weak_unit_stamp_!=unit_weak_stamp()) {
        weak_unit_stamp_.clear();
        unit_weak_dialog_->invalidate("The mapping, inputs, criteria or build state changed. Refresh the inputs.");
    }
    unit_weak_button_->setEnabled(!loading_ && !package_loading_ && !reads_suspended_ && !build_active_ &&
        !session_.busy() && (package_source()?bool(package_):session_.info().loaded && object_problem_.isEmpty()));
    update_build_context();
    const bool active = current();
    member_button_->setEnabled(archive_&&!loading_&&!reads_suspended_&&!build_active_);
    if(property("workspacePage").toBool())member_button_->setToolTip(member_button_->isEnabled()?QString{}:QString("Choose a library before choosing an object in it."));
    ignore_masks_->setEnabled(!package_source());
    masks_->setToolTip(masks_->isEnabled() ? QString("Compare raw bytes in this window without changing saved masks. Uncheck to use the saved policy. Package comparisons do not inherit project masks.") : QString("Choose Applied mapping and finish comparing this object before reviewing masks."));
    const bool has_statistics = result_ && result_->data_statistics;
    view_->update_data_controls(view_frame(),active,reads_suspended_);
    record_scope_status_->setVisible(has_statistics);
    if (record_comparison_) {
        const auto& pair = record_comparison_->inputs;
        record_scope_status_->setText((active ? QString{} : QStringLiteral("Scores out of date · "))
            + (record_selected_ ? QStringLiteral("Record scope") : QStringLiteral("Full allocation"))
            + QString(" · comparing %1/%2 bytes · allocation sizes %3/%4 bytes · unclassified trailing %5/%6 bytes (original/your object)")
                .arg(capture_.input->size).arg(base_input_->size)
                .arg(pair.target().allocation().size).arg(pair.base().allocation().size)
                .arg(pair.target().trailing_size()).arg(pair.base().trailing_size()));
        record_scope_status_->setToolTip("Original: " + text(pair.target().explanation())
            + "\nYour object: " + text(pair.base().explanation())
            + "\nFull allocation includes unclassified bytes. Their purpose is unknown.");
    } else {
        record_scope_status_->setText((active ? QString{} : QStringLiteral("Scores out of date · "))
            + (displayed_full_allocation_ ? QStringLiteral("Full allocation · data padding inference disabled")
                : QStringLiteral("Whole symbol · no separate record")));
        record_scope_status_->setToolTip(package_source()
            ? "This package gives no compiler profile for fixed-record boundaries. The current project's profile does not apply."
            : "The comparison still uses the bounds read from your object.");
    }
    statistics_->setVisible(has_statistics);
    if (has_statistics) statistics_->setText((active ? QString{} : QStringLiteral("Scores out of date · "))
        + ((result_->policy || result_->masked)?QStringLiteral("All bytes before masks and padding choices · "):QString{})
        + symbol_detail_text(diff::format_data_statistics(*result_->data_statistics)));
    if (!active) status_->setToolTip({});
    const auto fields = row_references();
    const auto row = view_->selection().row();
    const auto* original = original_row();
    visit_->setEnabled(original && original_rva(capture_.input->address + original->offset));
    visit_->setText(!original || original->kind == diff::Line::Kind::Code
        ? "Show instruction in mapper" : "Show original bytes in mapper");
    const auto operand = original ? operand_target(*original, fields) : std::nullopt;
    visit_operand_->setVisible(operand.has_value());
    visit_operand_->setEnabled(operand.has_value());
    if (operand) {
        const auto va = va_text(operand->value, session_.info().image_base);
        visit_operand_->setText(QString("Show target in mapper: %1").arg(va));
        visit_operand_->setToolTip(QString("Shows the referenced address %1 in the original executable.").arg(va));
    }
    rename_->setEnabled(mapping_editable() && capture_.symbol.has_value());
    // The label says which symbol it renames, so it cannot be read as an action on the selected row.
    if (capture_.symbol && !capture_.symbol->name.empty()) {
        const auto raw = text(capture_.symbol->name);
        const auto shown = printable_symbol_name(raw_names_->isChecked() ? raw : readable_symbol_name(raw));
        rename_->setText(QString("Rename %1 in the mapping…").arg(elide_middle(shown, ui::menu_name_characters).replace('&', "&&")));
        // The label may be cut and readable; the tooltip has the whole of it, and the raw name when that differs.
        rename_->setToolTip(shown == raw ? QString("Changes the raw linkage name of %1 in the mapping.").arg(raw)
                                         : QString("%1\n%2\nChanges this raw linkage name in the mapping.").arg(shown, raw));
    } else {
        rename_->setText("Rename original symbol…");
        rename_->setToolTip("Compare an original symbol before renaming it in the mapping.");
    }
    accept_->setEnabled(editable() && std::ranges::any_of(fields, [](const auto *f)
                                                          { return f->state == diff::ReferenceState::Rejected; }));
    rebind_->setEnabled(
        editable() &&
        std::ranges::any_of(fields, [](const auto *f)
                            { return f->state == diff::ReferenceState::Accepted && !f->weak_target && !f->no_name; }));
    // For the whole symbol, not the selected row.
    add_missing_->setEnabled(editable() && base_input_ && capture_.image && capture_.input->native_member.empty() &&
                             observed_reference_count(*capture_.input) > 0);
    const bool weak_available = weak_repair_available();
    weak_repair_->setEnabled(weak_available);
    weak_repair_->setVisible(weak_available);
    replicated_review_->setEnabled(session_.info().loaded && !session_.busy());
    update_add_to_module();
    const bool ordinary_available = ordinary_repair_available();
    ordinary_repair_->setEnabled(ordinary_available);
    ordinary_repair_->setVisible(ordinary_available);
    rebind_->setVisible(!weak_available);
    save_->setEnabled(session_.info().dirty && !session_.busy());
    preferences_->setEnabled(editable());
    preferences_->setToolTip(preferences_->isEnabled()
                                 ? QString("Makes these criteria and padding the project's default. File > Save "
                                           "saves it. Undo reverses it.")
                                 : QString("Choose Applied mapping before saving project defaults."));
    // Pressing it when this exact pair is already in the settings would change nothing. A symbol with no module
    // stays enabled, so the press says why no pair can be saved for it.
    bool pair_saved = false;
    if (mapping_editable() && base_input_ && capture_.input) {
        try {
            const auto unit = ProjectScores::unit(capture_.revision, *capture_.input);
            const auto target = diff::pair_id(*capture_.input);
            pair_saved = !unit.empty() && std::ranges::any_of(capture_.revision.diff_configuration().pairs(), [&](const auto& pair) {
                return pair.unit == unit && pair.target == target && pair.base_symbol == base_input_->name;
            });
        } catch (const std::exception&) {
        }
    }
    pair_->setEnabled(mapping_editable() && base_input_ != nullptr && !pair_saved);
    pair_->setToolTip(
        pair_saved ? QString("These two symbols are already paired.")
        : pair_->isEnabled()
            ? QString("Stores this original symbol and the symbol of your object as a pair. A remembered pair takes "
                      "precedence when Symbol follows the mapper. Undo can reverse it, and File > Save writes it.")
            : QString("Choose Applied mapping and a paired symbol before pairing the symbols."));
    pair_definition_->setEnabled(
        base_ && !package_source() && view_->source() == static_cast<int>(DiffTargetSource::Applied) &&
        session_.info().loaded && !session_.busy() && !loading_ && !build_active_ && !reads_suspended_ && object_problem_.isEmpty());
    masks_->setEnabled(editable());
    masks_->setToolTip(
        masks_->isEnabled()
            ? QString("Compare raw bytes in this window without changing saved masks. Uncheck to use the saved policy. "
                      "Package comparisons do not inherit project masks.")
            : QString("Choose Applied mapping and finish comparing this object before reviewing masks."));
    const auto *selected =
        active && view_->selection().isValid() && row >= 0 && row < view_->row_count()
            ? side_line(view_->projected_rows()[static_cast<std::size_t>(row)], view_->selection().column())
            : nullptr;
    const auto *selected_input = view_->selection().column() == 1 ? base_input_.get() : capture_.input.get();
    mask_->setEnabled(editable() && one_side_ == OneSide::None && selected && selected_input && selected->length &&
                      selected->offset <= selected_input->bytes.size() &&
                      selected->length <= selected_input->bytes.size() - selected->offset);
    if (apply_names_)
    {
        const auto count = name_proposals_ ? name_proposals_->rows.size() : 0;
        apply_names_->setText(count == 0 ? QString("Apply names in the mapping…") :
                             count == 1 ? QString("Apply 1 name in the mapping…")
                                        : QString("Apply %1 names in the mapping…").arg(count));
        apply_names_->setEnabled(mapping_editable() && count != 0);
        apply_names_->setToolTip(count == 0 ? QString("There are no names to apply for this object.")
                                 : mapping_editable()
                                     ? QString("Review these names before applying them to the mapping.")
                                     : QString("Finish this comparison in Applied mapping before applying names."));
    }
    if (copy_mapping_name_)
    {
        const auto choices = selected_names();
        copy_mapping_name_->setEnabled(!choices.empty() && name_proposals_ &&
                                       !name_proposals_->rows[choices.front()].current_name.empty());
        if (property("workspacePage").toBool())
            copy_mapping_name_->setToolTip(copy_mapping_name_->isEnabled()
                                               ? QString("Copy the current mapping name.")
                                               : QString("This difference has no current mapping name to copy."));
    }
    update_name_fix();
    update_chrome();
}

void SymbolPage::update_comparison_status()
{
    if (current() && view_->rendered_result()) {
        const bool previous_object = project_row_ && object_changed_;
        const auto note = build_active_ ? " · build in progress: your object from before it"
            : previous_object ? " · compared the previous object: the file changed on disk" : "";
        set_status(comparison_status_ + row_coverage(*view_->rendered_result()) + note, previous_object);
    }
}


void SymbolPage::show_row()
{
    if (!result_) return;
    const auto index = view_->selection().row();
    if (index < 0 || index >= view_->row_count()) return;
    auto lines = row_lines(index);
    const auto group_note=replicated_note(capture_.replicated.get());
    if(!group_note.isEmpty())lines.push_back(group_note);
    lines += view_->field_lines(index);
    const bool has_field = current_field() != nullptr;
    copy_field_name_->setEnabled(has_field); copy_field_address_->setEnabled(has_field);
    for (const auto& diagnostic : diff::scored_result(*result_).diagnostics) lines.push_back(symbol_detail_text(diagnostic));
    QStringList annotations;
    for (const auto& annotation : diff::scored_result(*result_).annotations) annotations.push_back(symbol_detail_text(annotation));
    add_new_lines(lines, annotations);
    if (capture_.source == DiffTargetSource::Package) lines.push_back("Read-only package. Mapping edits and project defaults do not change this source.");
    if (!current()) lines.push_back("Scores out of date. Refresh (F5) before editing or navigating.");
    explain_->setPlainText(lines.join('\n')); actions();
}
const diff::Line* SymbolPage::original_row() const
{
    if (!current() || !navigation_available()) return nullptr;
    const auto row = view_->selection().row();
    if (row < 0 || row >= view_->row_count()) return nullptr;
    const auto& line = view_->projected_rows()[static_cast<std::size_t>(row)].target;
    return line ? &*line : nullptr;
}
std::optional<Rva> SymbolPage::original_rva(std::uint64_t va) const
{
    const auto base = session_.info().image_base;
    if (va < base || va - base >= session_.info().image_size) return {};
    return Rva{static_cast<std::uint32_t>(va - base)};
}
namespace {
std::uint32_t original_word(std::span<const std::byte> bytes, std::size_t at, unsigned width = 4)
{
    std::uint32_t word = 0;
    for (unsigned n = 0; n < width; ++n) word |= std::to_integer<std::uint32_t>(bytes[at + n]) << (8 * n);
    return word;
}
std::vector<std::uint32_t> read_highlow_fields(const PeImage& image)
{
    const auto dir = image.directory(ImageDirectory::BaseRelocation);
    // Navigation runs on the UI thread. Read a bounded table once for this image, never on every selection.
    if (!dir.rva || !dir.size || dir.size > 2 * 1024 * 1024) return {};
    const auto file = image.file_offset(Rva{dir.rva}, dir.size);
    if (!file) return {};
    const auto bytes = image.bytes().subspan(*file, dir.size);
    std::vector<std::uint32_t> fields;
    for (std::size_t at = 0; at < bytes.size();) {
        if (bytes.size() - at < 8) return {};
        const auto page = original_word(bytes, at), size = original_word(bytes, at + 4);
        if (page % 4096 || page >= image.image_size() || size < 8 || size % 4 || size > bytes.size() - at) return {};
        for (std::size_t offset = at + 8; offset < at + size; offset += 2) {
            const auto entry = original_word(bytes, offset, 2);
            switch (entry >> 12) {
            case 0: case 1: case 2: break;
            case 3: {
                const auto field = std::uint64_t(page) + (entry & 0xfff);
                if (field + 4 > image.image_size()) return {};
                fields.push_back(static_cast<std::uint32_t>(field));
                break;
            }
            case 4: // HIGHADJ consumes a second word; it is not a relocation entry.
                offset += 2;
                if (offset >= at + size) return {};
                break;
            default: return {};
            }
        }
        at += size;
    }
    std::ranges::sort(fields);
    if (std::ranges::adjacent_find(fields) != fields.end()) return {};
    return fields;
}
} // namespace
std::optional<Rva> SymbolPage::operand_target(const diff::Line& line, std::span<const diff::Reference* const> fields)
{
    const auto& input = *capture_.input;
    const auto& image = capture_.image;
    const auto va = input.address + line.offset;
    const auto start = original_rva(va);
    const std::uint64_t end = std::uint64_t(line.offset) + line.length;
    if (!image || !start || !line.length || end > input.bytes.size() || line.kind == diff::Line::Kind::Padding)
        return {};
    const auto file = image->file_offset(*start, line.length);
    if (!file) return {};
    const auto bytes = image->bytes().subspan(*file, line.length);
    if (!std::ranges::equal(bytes, std::span(input.bytes).subspan(line.offset, line.length))) return {};

    const auto operand = view_->original_operand_hit();
    if (operand.explicit_hit && !operand.field) return {};
    std::optional<Rva> target;
    bool ambiguous = false;
    const auto add = [&](std::uint32_t field, std::uint64_t address) {
        if (operand.explicit_hit && field != *operand.field) return;
        const auto at = original_rva(address);
        if (!at) return;
        if (target && *target != *at) ambiguous = true;
        target = at;
    };
    for (const auto* field : fields) {
        // Observations can come from the rebuilt object, even in code. A matching number is not proof.
        if (field->offset < line.offset || std::uint64_t(field->offset) + 4 > end || field->width != 4 ||
            field->target_absolute_value || field->state != diff::ReferenceState::Accepted) continue;
        const auto offset = field->offset - line.offset;
        const auto word = original_word(bytes, offset);
        if (line.kind == diff::Line::Kind::Data) {
            // Data comparisons can mark a rebuilt field as accepted when its target matches. The
            // corresponding original mapping record is the independent evidence, not that match.
            if (field->type != 6 || field->native_id.empty()) continue;
            const auto* mapped = diffzilla::find_by_id(nullptr, capture_.revision.references(), field->native_id);
            if (mapped && mapped->source.value == start->value + offset && mapped->kind == RelocationKind::Dir32 &&
                mapped->state == ReferenceState::Accepted && (field->target_address || mapped->observed_target))
                add(field->offset, word);
        } else if (field->type == 6 && (field->target_address || field->local_target_offset)) {
            add(field->offset, word);
        } else if (field->type == 20) {
            add(field->offset, static_cast<std::uint32_t>(va + offset + 4 + std::bit_cast<std::int32_t>(word)));
        }
    }
    if (line.kind == diff::Line::Kind::Data) {
        if (relocation_image_.lock() != image) {
            highlow_fields_ = read_highlow_fields(*image);
            relocation_image_ = image;
        }
        const auto limit = std::uint64_t(start->value) + line.length;
        for (auto field = std::ranges::lower_bound(highlow_fields_, start->value);
             field != highlow_fields_.end() && std::uint64_t(*field) + 4 <= limit; ++field) {
            const auto offset = *field - start->value;
            add(line.offset + offset, original_word(bytes, offset));
        }
    }
    // Direct relative control flow and an absolute memory operand are addresses even without a relocation.
    // A number in an immediate or a register-dependent address is not evidence by itself.
    if (line.kind == diff::Line::Kind::Code) {
        const auto decoder = detail::code_decoder();
        ZydisDecodedInstruction instruction{};
        std::array<ZydisDecodedOperand, ZYDIS_MAX_OPERAND_COUNT> operands{};
        if (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, bytes.data(), bytes.size(), &instruction, operands.data())) &&
            instruction.length == bytes.size()) {
            unsigned immediate = 0;
            for (unsigned n = 0; n < instruction.operand_count_visible; ++n) {
                const auto& operand = operands[n];
                ZyanU64 address = 0;
                if (operand.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    if (immediate < 2 && operand.imm.is_relative &&
                        ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instruction, &operand, va, &address)))
                        add(line.offset + instruction.raw.imm[immediate].offset, address);
                    ++immediate;
                } else if (operand.type == ZYDIS_OPERAND_TYPE_MEMORY && operand.mem.segment == ZYDIS_REGISTER_DS &&
                           operand.mem.base == ZYDIS_REGISTER_NONE && operand.mem.index == ZYDIS_REGISTER_NONE &&
                           instruction.raw.disp.size &&
                           ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instruction, &operand, va, &address))) {
                    add(line.offset + instruction.raw.disp.offset, address);
                }
            }
        }
    }
    return ambiguous ? std::nullopt : target;
}
void SymbolPage::visit_row()
{
    if (const auto* line = original_row())
        if (const auto at = original_rva(capture_.input->address + line->offset)) navigate_(*at);
}
void SymbolPage::visit_operand()
{
    if (const auto* line = original_row())
        if (const auto at = operand_target(*line, row_references())) navigate_(*at);
}
void SymbolPage::follow_row()
{
    if (const auto* line = original_row(); line && follow_mapper_cursor_) {
        const auto offset = view_->selected_field().value_or(line->offset);
        if (const auto at = original_rva(capture_.input->address + offset)) follow_mapper_cursor_(*at);
    }
}
void SymbolPage::step_symbol(bool forward, bool unmatched_only)
{
    if(project_row_&&!package_source()){
        const auto scores=context_->project_scores();const auto frame=scores->frame_for_row(*project_row_);if(!frame)return;
        if (unmatched_only && (status_out_of_date_ || object_changed_ || build_active_ || session_.busy() ||
            frame->capture.generation != session_.info().generation || frame->capture.epoch != session_.revision_epoch())) {
            statusBar()->showMessage("Scores out of date. Refresh before stepping by score.", 3000);
            return;
        }
        const auto& rows=frame->object_rows.value({project_row_->facts["input"].toString(),project_row_->facts["member_identity"].toString()});
        qsizetype position=-1;
        if(const auto same=same_symbol_row(*frame,project_row_->facts,project_row_->facts["input"].toString(),project_row_->facts["member_identity"].toString());same>=0)
            position=std::ranges::find(rows,same)-rows.begin();
        // With the shown row not in the list, a backward step starts after the last row, as a forward one starts before the first.
        if(position<0&&!forward)position=static_cast<qsizetype>(rows.size());
        for(auto n=position+(forward?1:-1);n>=0&&n<static_cast<qsizetype>(rows.size());n+=forward?1:-1){const auto facts=frame->symbols[rows[n]].toObject();
            if(unmatched_only&&facts["strict_percent"].isDouble()&&facts["strict_percent"].toDouble()>=100.0)continue;
            compare_project_row(scores->row(frame,facts));return;
        }
        statusBar()->showMessage(forward?QString("No symbol after this one meets the selection."):QString("No symbol before this one meets the selection."),3000);return;
    }
    // Direct Symbol views can step using sidebar scores even while the current
    // function is loading, or with report scores and no original executable.
    auto* list = package_source() ? package_symbols_ : symbols_;
    const auto symbol = [](const QListWidgetItem& item) {
        return item.data(Qt::UserRole).isValid() || item.data(SymbolListDelegate::original_symbol_role).isValid();
    };
    const auto full = [](const QListWidgetItem& item) {
        const auto score = item.data(SymbolListDelegate::score_role);
        return score.isValid() && score.toDouble() >= 100.0;
    };
    // Follow can show a symbol without choosing its row: then the step starts from the row marked as shown.
    auto start = list->currentRow();
    for (int row = 0; start < 0 && row < list->count(); ++row)
        if (!list->item(row)->isHidden() && list->item(row)->data(SymbolListDelegate::displayed_role).toBool()) start = row;
    // With no row to start from, a backward step starts after the last row, as a forward one starts before the first.
    if (start < 0 && !forward) start = list->count();
    for (int row = start + (forward ? 1 : -1); row >= 0 && row < list->count(); row += forward ? 1 : -1) {
        const auto& item = *list->item(row);
        if (!symbol(item) || (unmatched_only && full(item))) continue;
        list->setCurrentRow(row);
        return;
    }
    if (!unmatched_only) return;
    // A step that does nothing must say why, or it reads as broken. Only on a step, so the list costs nothing per row.
    // Below 100% stops at every symbol without a full score, including one with no score.
    bool any = false, open = false;
    for (int row = 0; row < list->count() && !open; ++row) {
        const auto& item = *list->item(row);
        if (!symbol(item)) continue;
        any = true; open = !full(item);
    }
    statusBar()->showMessage(!any ? QStringLiteral("The list has no symbols yet.")
                             : !open ? QStringLiteral("Every symbol in the list scores 100%.")
                             : forward ? QStringLiteral("Every symbol after this one scores 100%.")
                                       : QStringLiteral("Every symbol before this one scores 100%."), 3000);
}

std::vector<std::size_t> SymbolPage::selected_names() const
{
    std::vector<std::size_t> selected;
    const auto index=view_->selection().row();
    if(!result_ || !base_input_ || !capture_.input || !capture_.image || !name_proposals_ || index<0 || index>=view_->row_count())return selected;
    const auto& row=view_->projected_rows()[static_cast<std::size_t>(index)];if(!row.target)return selected;
    for(const auto& operand:result_->name_operands) {
        if(operand.original_offset<row.target->offset || operand.original_offset>=std::uint64_t(row.target->offset)+row.target->length)continue;
        const auto field=std::ranges::find(base_input_->references,operand.base_offset,&diff::Reference::offset);
        if(field==base_input_->references.end())continue;
        const auto address=std::int64_t(operand.original_address)-field->addend;
        for(std::size_t i=0;i<name_proposals_->rows.size();++i) {
            const auto& proposal=name_proposals_->rows[i];
            if(address==std::int64_t(capture_.image->image_base())+proposal.rva && proposal.proposed==field->target_name
                && std::ranges::find(selected,i)==selected.end())selected.push_back(i);
        }
    }
    return selected;
}
bool SymbolPage::function_has_name_fix() const
{
    if(!result_ || !base_input_ || !capture_.input || !capture_.image || !name_proposals_)return false;
    const auto rows=view_->projected_rows();
    for(const auto& operand:result_->name_operands) {
        const auto field=std::ranges::find(base_input_->references,operand.base_offset,&diff::Reference::offset);
        if(field==base_input_->references.end())continue;
        const auto address=std::int64_t(operand.original_address)-field->addend;
        const bool proposed=std::ranges::any_of(name_proposals_->rows,[&](const auto& proposal){
            return address==std::int64_t(capture_.image->image_base())+proposal.rva && proposal.proposed==field->target_name;});
        if(!proposed)continue;
        // The same test as selected_names(): the operand must lie in a row on screen.
        if(std::ranges::any_of(rows,[&](const diff::Row& row){return row.target && operand.original_offset>=row.target->offset
            && operand.original_offset<std::uint64_t(row.target->offset)+row.target->length;}))return true;
    }
    return false;
}
void SymbolPage::release_name_fix_room()
{
    name_fix_room_for_.clear();
    name_fix_checked_result_=nullptr;name_fix_checked_names_=nullptr;
    view_->reserve_name_fix(false);
}
void SymbolPage::update_name_fix_room()
{
    // The suggestion's line is saved for the whole function when any of its rows has a suggestion, so moving between
    // its rows never moves the table. It stays while the same original is compared with the same object: when the last
    // name is applied, the rows do not jump up under the pointer. A one-sided comparison has no suggestion.
    const auto original=capture_.input ? diff::selection_id(*capture_.input) : std::string_view{};
    if(original.empty() || one_side_!=OneSide::None) { release_name_fix_room(); return; }
    const std::string comparison=std::string(original)+'\n'+utf8(name_fix_object_);
    if(comparison!=name_fix_room_for_) {
        release_name_fix_room();
        name_fix_room_for_=comparison;
    }
    if(view_->name_fix_reserved())return;
    if(name_fix_checked_result_==result_.get() && name_fix_checked_names_==name_proposals_.get())return;
    name_fix_checked_result_=result_.get();name_fix_checked_names_=name_proposals_.get();
    if(function_has_name_fix())view_->reserve_name_fix(true);
}
void SymbolPage::update_name_fix()
{
    update_name_fix_room();
    const auto selected=selected_names();
    if(selected.empty()){view_->set_name_fix(-1,{},false);return;}
    const auto& proposal=name_proposals_->rows[selected.front()];
    const auto& row = view_->projected_rows()[static_cast<std::size_t>(view_->selection().row())];
    const auto offset = row.target ? row.target->offset : row.base->offset;
    const auto description=!proposal.conflict.empty()?text(proposal.conflict)
        :!proposal.current_name.empty()?QString("the original calls this address %1, your object calls it %2.")
            .arg(text(proposal.current_name), text(proposal.proposed))
        :proposal.kind==SymbolKind::Function?QStringLiteral("the address has no name in the original.")
        :QStringLiteral("the relocation has no name in the original.");
    view_->set_name_fix(static_cast<int>(offset),description,mapping_editable() && proposal.selectable);
}
void SymbolPage::apply_names(bool selected_only)
{
    if(!mapping_editable() || !name_proposals_ || !capture_.image)return;
    const auto review=name_proposals_;auto selected=selected_names();
    if(!selected_only){selected.clear();for(std::size_t i=0;i<review->rows.size();++i)selected.push_back(i);}
    if(selected.empty())return;
    const auto generation=capture_.generation,epoch=capture_.epoch,request=displayed_request_;
    const auto view_revision=view_->revision();
    const auto row=view_->selection().row();
    QPointer<SymbolPage> self(this);
    QPointer<ApplyNamesDialog> dialog = new ApplyNamesDialog(*review,capture_.image->image_base(),selected,this);
    const auto outcome = dialog->exec();
    const auto ticked = dialog ? dialog->ticked() : std::vector<std::size_t>{};
    delete dialog.data();
    if (outcome != QDialog::Accepted || !self || !self->isVisible()) return;
    if (session_.busy()) {
        view_->set_name_apply_warning("Wait for the mapping operation to finish, then review the names again.");
        return;
    }
    if (!mapping_editable() || generation != capture_.generation || epoch != capture_.epoch ||
        epoch != session_.revision_epoch() || request != displayed_request_ || review != name_proposals_ ||
        (selected_only && (row != view_->selection().row() || view_revision != view_->revision()))) {
        view_->set_name_apply_warning("The comparison changed. Open the name review again.");
        return;
    }
    if (ticked.empty()) return;
    const auto selected_row = project_row_basis_;
    const auto selector = selector_;
    const auto base = base_;
    const auto base_symbol = base_symbol_;
    const auto applied_name = ticked.size() == 1 ? text(review->rows.at(ticked.front()).proposed) : QString("names");
    view_->set_name_apply_warning({});
    session_.apply_names(review, ticked, generation, epoch,
        [self, selected_row, selector, base, base_symbol, applied_name, epoch, request, selected_only, row, view_revision]
        (Session::NamesApplyResult outcome) {
            if (!self || !self->isVisible() || self->session_.revision_epoch() != epoch ||
                self->displayed_request_ != request || self->project_row_basis_ != selected_row ||
                self->selector_ != selector || self->base_ != base || self->base_symbol_ != base_symbol ||
                self->view_->source() != static_cast<int>(DiffTargetSource::Applied)) return;
            const bool same_instruction = !selected_only ||
                (self->view_->selection().row() == row && self->view_->revision() == view_revision);
            if (!outcome.error.isEmpty() && same_instruction) {
                self->view_->set_name_apply_warning((outcome.applied ? QStringLiteral("Names were applied, but the view could not update:\n")
                                                                    : QStringLiteral("Names were not applied:\n")) + outcome.error);
            } else if (!outcome.refused.empty() && same_instruction) {
                self->view_->set_name_apply_warning(QStringLiteral("Names left alone:\n") + outcome.refused.join('\n'));
            }
            if (outcome.applied && selected_row && !self->context_->project_scores()->refresh_after_mapping(*selected_row->frame)) {
                self->set_status(QString("Applied %1 in the mapping. Scores out of date. Choose Refresh to check this row again.").arg(applied_name), true);
                self->actions();
            }
        });
}
void SymbolPage::rename_symbol()
{
    if (!mapping_editable() || !capture_.symbol) return;
    QPointer<SymbolPage> self(this);
    const auto generation = capture_.generation, request = displayed_request_;
    const auto symbol = *capture_.symbol;
    QPointer<QInputDialog> dialog(new QInputDialog(this));
    dialog->setObjectName("diffRenameMappedSymbol");
    dialog->setWindowTitle("Rename symbol in the mapping");
    dialog->setLabelText("New linkage name in the mapping");
    dialog->setTextValue(base_input_ ? text(base_input_->name) : text(symbol.name));
    const auto accepted = dialog->exec() == QDialog::Accepted;
    const auto name = dialog && accepted ? dialog->textValue() : QString{};
    delete dialog.data();
    if (!self || !current() || capture_.generation != generation || displayed_request_ != request || name.isEmpty()) return;
    SymbolEdit edit;
    edit.symbol_id = symbol.id; edit.name = name; edit.display_name = text(symbol.display_name);
    edit.contribution_id = symbol.contribution_id; edit.rva = symbol.rva; edit.binding = symbol.binding; edit.kind = symbol.kind;
    edit.size = symbol.size; edit.type_id = symbol.type_id;
    session_.update_symbol(edit);
}
void SymbolPage::accept_reference()
{
    if (!editable()) return;
    QPointer<SymbolPage> self(this);
    const auto generation = capture_.generation, request = displayed_request_;
    std::vector<const diff::Reference*> candidates;
    QStringList choices;
    for (const auto* candidate : row_references()) {
        const auto& field = *candidate;
        if (field.state == diff::ReferenceState::Rejected && !field.native_id.empty()) {
            candidates.push_back(&field); choices.push_back(QString("+%1 → %2 %3").arg(field.offset, 0, 16).arg(text(field.target_name), text(field.native_id)));
        }
    }
    if (choices.empty()) { report_problem("No struck-out relocation is selected. Select one to restore it."); return; }
    bool ok = false;
    const auto choice = QInputDialog::getItem(this, "Restore relocation", "Choose the struck-out relocation to restore:", choices, 0, false, &ok);
    if (!self || !ok || !current() || capture_.generation != generation || displayed_request_ != request) return;
    const auto index = choices.indexOf(choice);
    if (index >= 0) {
        session_.decide_references({candidates[static_cast<std::size_t>(index)]->native_id}, diffzilla::ReferenceState::Accepted);
    }
}
void SymbolPage::add_missing_references()
{
    if (!editable() || !base_input_ || !capture_.image) return;
    QPointer<SymbolPage> self(this);
    const auto generation = capture_.generation, epoch = capture_.epoch;
    const auto request = displayed_request_;
    diff::MissingReferencePlan plan;
    try {
        plan = diff::plan_missing_references(capture_.revision, *capture_.image, *capture_.input, *base_input_);
    } catch (const std::exception& error) {
        report_problem(QString::fromUtf8(error.what()));
        return;
    }
    if (!plan.refusal.empty()) { report_problem(text(plan.refusal)); return; }
    QPointer<QDialog> dialog(new QDialog(this));
    dialog->setObjectName("diffMissingReferences");
    dialog->setWindowTitle("Add the missing references");
    auto* layout = new QVBoxLayout(dialog);
    const auto added = plan.added.size(), left = plan.left_out.size();
    auto* summary = new QLabel(dialog);
    summary->setObjectName("diffMissingReferencesSummary");
    summary->setWordWrap(true);
    summary->setText(QString("%1 read from the original's bytes. %2 point where your relocation points and can be added. "
                             "%3 left out.")
                         .arg(observed_reference_summary(plan.observed))
                         .arg(added)
                         .arg(left));
    layout->addWidget(summary);
    QStringList lines;
    for (const auto& add : plan.added)
        lines.push_back(QString("+%1 → %2").arg(add.offset, 0, 16).arg(text(add.target)));
    if (!plan.left_out.empty()) {
        if (!lines.isEmpty()) lines.push_back({});
        lines.push_back("Left out:");
        for (const auto& out : plan.left_out)
            lines.push_back(QString("+%1 %2").arg(out.offset, 0, 16).arg(text(out.reason)));
    }
    auto* list = new QPlainTextEdit(lines.join('\n'), dialog);
    list->setObjectName("diffMissingReferencesList");
    list->setReadOnly(true);
    list->setLineWrapMode(QPlainTextEdit::NoWrap);
    layout->addWidget(list, 1);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, dialog);
    buttons->button(QDialogButtonBox::Ok)->setText(added == 1 ? QStringLiteral("Add 1 reference") : QString("Add %1 references").arg(added));
    buttons->button(QDialogButtonBox::Ok)->setEnabled(added > 0);
    connect(buttons, &QDialogButtonBox::accepted, dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
    layout->addWidget(buttons);
    const auto accepted = dialog->exec() == QDialog::Accepted;
    delete dialog.data();
    if (!self || !accepted || !current() || capture_.generation != generation || displayed_request_ != request) return;
    session_.add_missing_references(std::move(plan.operations), diff::missing_references_label(plan), generation, epoch);
}
QString SymbolPage::unit_weak_stamp() const
{
    auto scope=package_source()?package_unit_->currentText():unit_filter_->text();
    if(!package_source() && scope.isEmpty() && capture_.input &&
       capture_.generation==session_.info().generation && capture_.source==static_cast<DiffTargetSource>(view_->source()))
        scope=text(capture_.input->native_unit);
    if(!package_source() && scope.isEmpty() && session_.info().modules.size()==1)
        scope=text(session_.info().modules.front().id);
    return QString("%1:%2:%3:%4:%5:%6:%7:%8:%9|").arg(base_request_).arg(package_request_)
        .arg(session_.info().generation).arg(view_->source()).arg(build_active_).arg(reads_suspended_)
        .arg(storage_->isChecked()).arg(externs_->isChecked()).arg(session_.busy())+scope+"|"+(base_?text(base_->comparison_identity()):QString{});
}
void SymbolPage::show_unit_weak()
{
    if(!unit_weak_button_->isEnabled())return;
    if(!unit_weak_dialog_) {
        QPointer<SymbolPage> self(this);
        unit_weak_dialog_=new UnitWeakDialog([self]{if(self)self->refresh_unit_weak();},this);
        unit_weak_dialog_->set_authoring([self](StableId declaration,std::optional<std::uint32_t> raw){
            if(self)self->review_weak_declaration(std::move(declaration),raw);
        });
    }
    unit_weak_dialog_->show();unit_weak_dialog_->raise();
    refresh_unit_weak();
}
void SymbolPage::refresh_unit_weak()
{
    if(!unit_weak_dialog_)return;
    if(loading_ || package_loading_ || reads_suspended_ || build_active_ || session_.busy()) {
        weak_unit_stamp_.clear();
        unit_weak_dialog_->invalidate("Inputs are busy or output reads are suspended; refresh when available.");
        return;
    }
    const auto stamp=unit_weak_stamp();weak_unit_stamp_=stamp;
    const auto dialog=unit_weak_dialog_;
    UnitWeakInputs input;input.base=base_problem_.isEmpty()?base_:nullptr;input.policy={storage_->isChecked(),externs_->isChecked()};
    if(!base_problem_.isEmpty())input.problem="Your object: "+base_problem_;
    dialog->loading();
    if(package_source()) {
        input.source="Export package (metadata already read)";
        if(!package_)input.problem="Open an export package first.";
        else {
            const auto query=package_unit_->currentText();
            const bool pinned=query==weak_unit_query_ && weak_unit_source_==static_cast<int>(DiffTargetSource::Package) && !weak_unit_id_.empty();
            const auto selector=pinned?weak_unit_id_:utf8(query);
            input.unit=selector;
            const diff::PackageUnit* selected=nullptr;
            for(const auto& unit:package_->units())if(unit.id==selector){selected=&unit;break;}
            if(!selected && !pinned)for(const auto& unit:package_->units())if(unit.name==selector) {
                if(selected){input.problem="More than one package object matches. Enter its object ID.";selected=nullptr;break;}
                selected=&unit;
            }
            if(!selected && input.problem.isEmpty())input.problem="Choose an object in the package.";
            if(selected) {
                weak_unit_query_=query;weak_unit_source_=static_cast<int>(DiffTargetSource::Package);weak_unit_id_=selected->id;
                input.unit=selected->id;
                try {
                    input.target=package_->object(selected->id);
                    input.package=package_;
                }catch(const ValidationError& e){input.problem=text(e.what());}
            }
        }
        dialog->set_inputs(std::move(input));return;
    }
    const auto source=static_cast<DiffTargetSource>(view_->source());
    auto query=utf8(unit_filter_->text());
    bool exact=unit_is_id_ && query==comparison_unit_;
    if(query.empty() && capture_.input && capture_.generation==session_.info().generation && capture_.source==source) {
        query=capture_.input->native_unit;exact=true;
    }
    if(query.empty() && session_.info().modules.size()==1) {
        query=session_.info().modules.front().id;exact=true;
    }
    if(query.empty()) {dialog->invalidate("Choose the object under Options… (Ctrl+,), then press Refresh.");return;}
    const auto raw_query=text(query);
    if(raw_query==weak_unit_query_ && weak_unit_source_==static_cast<int>(source) && !weak_unit_id_.empty()) {
        query=weak_unit_id_;exact=true;
    }
    input.source=source==DiffTargetSource::Saved?"Saved snapshot":"Applied draft";
    input.unit=query;
    QPointer<SymbolPage> self(this);
    session_.read_diff_unit(query,[self,dialog,stamp,input=std::move(input),raw_query,source](DiffUnitCapture capture) mutable {
        if(!self || !dialog || self->unit_weak_dialog_!=dialog || self->weak_unit_stamp_!=stamp || self->unit_weak_stamp()!=stamp)return;
        input.revision=std::move(capture.revision);input.image=std::move(capture.image);
        input.allow_authoring=source==DiffTargetSource::Applied && self->weak_declaration_button_->isEnabled();
        if(!capture.problem.isEmpty())input.problem+=(input.problem.isEmpty()?QString{}:QStringLiteral("\n"))+capture.problem;
        if(capture.unit) {
            input.unit=capture.unit->id;
            self->weak_unit_query_=raw_query;self->weak_unit_source_=static_cast<int>(source);self->weak_unit_id_=input.unit;
        }
        dialog->set_inputs(std::move(input));
    },source,exact);
}
std::pair<StableId,bool> SymbolPage::weak_decision_selection() const
{
    auto query=utf8(unit_filter_->text());
    bool exact=unit_is_id_ && query==comparison_unit_;
    if(query.empty() && capture_.input && capture_.generation==session_.info().generation
        && capture_.source==DiffTargetSource::Applied) {
        query=capture_.input->native_unit;exact=true;
    }
    if(query.empty() && session_.info().modules.size()==1) {
        query=session_.info().modules.front().id;exact=true;
    }
    return {std::move(query),exact};
}
QString SymbolPage::weak_decisions_stamp() const
{
    const auto [query,exact]=weak_decision_selection();
    return session_.info().root+"|"+session_.info().digest+"|"+
        QString("%1:%2:%3:%4:%5:%6|").arg(session_.info().generation).arg(view_->source())
            .arg(session_.busy()).arg(build_active_).arg(reads_suspended_).arg(exact)+text(query);
}
void SymbolPage::show_weak_decisions()
{
    if(!weak_decisions_button_->isEnabled())return;
    if(weak_removal_dialog_){weak_removal_dialog_->show();weak_removal_dialog_->raise();return;}
    auto [query,exact]=weak_decision_selection();
    if(query.empty()) {
        report_problem("Enter an object ID or unique name under Object, then open the saved weak declarations.");return;
    }
    const auto raw_query=text(query);
    if(raw_query==weak_decision_query_ && !weak_decision_unit_id_.empty()) {
        query=weak_decision_unit_id_;exact=true;
    }
    const auto stamp=weak_decisions_stamp();
    weak_decision_loading_=true;actions();
    QPointer<SymbolPage> self(this);
    session_.read_weak_decision_unit(query,[self,stamp,raw_query](DiffUnitCapture capture) {
        if(!self)return;
        self->weak_decision_loading_=false;self->actions();
        if(stamp!=self->weak_decisions_stamp())return;
        if(!capture.problem.isEmpty() || !capture.unit || !capture.revision.valid()) {
            self->report_problem("Stored decisions unavailable: "+capture.problem);return;
        }
        self->weak_decision_query_=raw_query;self->weak_decision_unit_id_=capture.unit->id;
        const auto generation=capture.generation,epoch=capture.epoch;
        QPointer<WeakRemovalDialog> dialog=new WeakRemovalDialog(std::move(capture.revision),
            std::move(capture.image),capture.unit->id,self);
        self->weak_removal_dialog_=dialog;self->weak_removal_stamp_=stamp;
        connect(&self->session_,&Session::busyChanged,dialog,[dialog](bool busy) {
            if(busy && dialog)dialog->invalidate("A mapping edit started. Close this review and select the inputs again.");
        });
        connect(&self->session_,&Session::infoChanged,dialog,[self,dialog,stamp] {
            if(dialog && (!self || stamp!=self->weak_decisions_stamp()))
                dialog->invalidate("The mapping changed. Close this review and select the inputs again.");
        });
        connect(dialog,&QDialog::finished,self,[self,dialog,generation,epoch,stamp](int outcome) {
            const auto review=dialog?dialog->review():std::optional<diff::WeakRemoval>{};
            const auto ordinary=dialog?dialog->ordinary_review():std::optional<diff::OrdinaryRepair>{};
            if(self && self->weak_removal_dialog_==dialog)self->weak_removal_dialog_.clear();
            if(dialog)dialog->deleteLater();
            if(!self || outcome!=QDialog::Accepted || (!review && !ordinary))return;
            if(stamp!=self->weak_decisions_stamp() || self->session_.busy()
                || self->session_.info().generation!=generation || self->package_source()
                || self->view_->source()!=static_cast<int>(DiffTargetSource::Applied)) {
                self->report_problem("The source changed and the stored decision edit was discarded. Prepare the review again.");return;
            }
            if(ordinary)self->session_.apply_ordinary_repair(*ordinary,generation,epoch);
            else self->session_.apply_weak_removal(*review,generation,epoch);
        });
        dialog->open();
    },exact);
}
void SymbolPage::repair_weak_reference()
{
    if(!weak_repair_available())return;
    const auto row=view_->selection().row();
    const auto& displayed=view_->projected_rows()[static_cast<std::size_t>(row)];
    std::vector<WeakSourceChoice> sources;
    std::vector<WeakBaseChoice> bases;
    for(const auto& field:capture_.input->references)if(field.state==diff::ReferenceState::Accepted
        && !field.native_id.empty() && field.offset>=displayed.target->offset
        && field.offset<std::uint64_t(displayed.target->offset)+displayed.target->length) {
        sources.push_back({field.native_id,field.weak_target || field.native_target.starts_with("anchor:")?StableId{}:field.native_target,
            QString("+0x%1 · %2 → %3").arg(field.offset,0,16).arg(text(field.native_id),text(field.target_name))});
    }
    const auto& raw=base_->symbols()[*displayed_base_symbol_];
    for(const auto& field:base_input_->references)if(field.weak_target && field.offset>=displayed.base->offset
        && field.offset<std::uint64_t(displayed.base->offset)+displayed.base->length) {
        const auto offset=base_input_->address-raw.value+field.offset;
        if(offset>UINT32_MAX)continue;
        bases.push_back({static_cast<std::uint32_t>(offset),QString("+0x%1 · %2 → %3 · search %4")
            .arg(offset,0,16).arg(text(field.target_name),text(field.weak_target->fallback_name)).arg(field.weak_target->search)});
    }
    if(sources.empty() || bases.empty())return;
    QPointer<SymbolPage> self(this);
    const auto generation=capture_.generation,epoch=capture_.epoch,request=displayed_request_,view=view_->revision();
    const auto object=base_;
    QPointer<WeakRepairDialog> dialog=new WeakRepairDialog(capture_.revision,capture_.image,*object,
        *displayed_base_symbol_,std::string(diff::selection_id(*capture_.input)),ProjectScores::unit(capture_.revision,*capture_.input),
        !capture_.input->native_emission.empty(),std::move(sources),std::move(bases),this);
    weak_dialog_=dialog;
    connect(&session_,&Session::busyChanged,dialog,[dialog](bool busy){
        if(busy && dialog)dialog->invalidate("A mapping edit started. Close this review and press Refresh before opening it again.");
    });
    connect(&session_,&Session::infoChanged,dialog,[self,dialog,generation,epoch]{
        if(dialog && (!self || self->capture_.generation!=generation || self->capture_.epoch!=epoch
            || self->session_.info().generation!=generation))
            dialog->invalidate("The mapping revision changed. Prepare a new review from the current comparison.");
    });
    connect(qApp,&QGuiApplication::applicationStateChanged,dialog,[dialog](Qt::ApplicationState state){
        if(state!=Qt::ApplicationActive && dialog)dialog->invalidate("The application lost focus. Refresh inputs before preparing another review.");
    });
    const auto outcome=dialog->exec();
    const auto reviewed=dialog?dialog->review():std::optional<diff::WeakRepair>{};
    if(self && self->weak_dialog_==dialog)self->weak_dialog_.clear();
    if(dialog)dialog->deleteLater();
    if(!self || outcome!=QDialog::Accepted || !reviewed)return;
    if(!editable() || build_active_ || loading_ || capture_.generation!=generation || capture_.epoch!=epoch
        || displayed_request_!=request || view_->revision()!=view || base_!=object) {
        report_problem("Weak repair discarded because the displayed inputs changed. Refresh and prepare a new review.");return;
    }
    session_.apply_weak_repair(*reviewed,*object,generation,epoch);
}
bool SymbolPage::weak_repair_available() const
{
    if(!editable() || build_active_ || loading_ || !capture_.image || !base_ || !base_input_
        || !displayed_base_symbol_ || *displayed_base_symbol_>=base_->symbols().size())return false;
    const auto row=view_->selection().row();
    if(row<0 || row>=view_->row_count())return false;
    const auto& displayed=view_->projected_rows()[static_cast<std::size_t>(row)];
    if(!displayed.target || !displayed.base || !displayed.target->length || !displayed.base->length
        || base_input_->address<base_->symbols()[*displayed_base_symbol_].value)return false;
    const bool left=std::ranges::any_of(capture_.input->references,[&](const auto& field){
        return field.state==diff::ReferenceState::Accepted && !field.native_id.empty()
            && field.offset>=displayed.target->offset
            && field.offset<std::uint64_t(displayed.target->offset)+displayed.target->length;
    });
    return left && std::ranges::any_of(base_input_->references,[&](const auto& field){
        return field.weak_target && field.offset>=displayed.base->offset
            && field.offset<std::uint64_t(displayed.base->offset)+displayed.base->length;
    });
}

std::vector<const diff::Reference*> SymbolPage::ordinary_repair_fields() const
{
    std::vector<const diff::Reference*> fields;
    if(!current() || !capture_.input)return fields;
    const auto row=view_->selection().row();
    if(row<0 || row>=view_->row_count())return fields;
    const auto& selected=view_->projected_rows()[static_cast<std::size_t>(row)];
    if(!selected.target)return fields;
    for(const auto& field:capture_.input->references)
        if(field.state==diff::ReferenceState::Accepted && !field.native_id.empty() &&
            field.offset<std::uint64_t(selected.target->offset)+selected.target->length &&
            std::uint64_t(field.offset)+field.width>selected.target->offset)
            fields.push_back(&field);
    return fields;
}
bool SymbolPage::ordinary_repair_available() const
{
    return editable() && !build_active_ && !loading_ && !reads_suspended_ && capture_.image &&
        !ordinary_repair_fields().empty();
}
void SymbolPage::review_ordinary_reference()
{
    if(!ordinary_repair_available())return;
    struct Choice{StableId id;QString label;};
    std::vector<Choice> choices;
    for(const auto* f:ordinary_repair_fields())
        choices.push_back({f->native_id,QString("+0x%1 · %2 → %3").arg(f->offset,0,16).arg(text(f->native_id),text(f->target_name))});
    if(choices.empty())return;
    QPointer<SymbolPage> self(this);
    const auto generation=capture_.generation,epoch=capture_.epoch,request=displayed_request_,view=view_->revision();
    std::size_t selected=0;
    if(choices.size()>1){
        QStringList labels;for(const auto& c:choices)labels.push_back(c.label);
        bool ok=false;const auto value=QInputDialog::getItem(this,"Mark relocation as not weak","Choose the relocation to mark as not weak:",labels,0,false,&ok);
        if(!self||!ok)return;
        const auto at=labels.indexOf(value);if(at<0)return;selected=static_cast<std::size_t>(at);
    }
    if(!editable() || build_active_ || reads_suspended_ || capture_.generation!=generation ||
        capture_.epoch!=epoch || displayed_request_!=request || view_->revision()!=view)return;
    const bool copied=!capture_.input->native_emission.empty();
    diff::OrdinaryRepairRequest chosen{ProjectScores::unit(capture_.revision,*capture_.input),choices[selected].id,
        copied?FoldSourceContext::Emission:FoldSourceContext::Canonical,
        copied?capture_.input->native_emission:StableId{}};
    QPointer<OrdinaryRepairDialog> dialog=new OrdinaryRepairDialog(capture_.revision,capture_.image,std::move(chosen),this);
    ordinary_dialog_=dialog;
    connect(&session_,&Session::busyChanged,dialog,[dialog](bool busy){
        if(busy&&dialog)dialog->invalidate("A mapping edit started. Close this review and prepare it again.");
    });
    connect(&session_,&Session::infoChanged,dialog,[self,dialog,generation,epoch]{
        if(dialog&&(!self||self->capture_.generation!=generation||self->capture_.epoch!=epoch||
            self->session_.info().generation!=generation))
            dialog->invalidate("The mapping changed. Close this review and prepare it again.");
    });
    connect(qApp,&QGuiApplication::applicationStateChanged,dialog,[dialog](Qt::ApplicationState state){
        if(state!=Qt::ApplicationActive&&dialog)dialog->invalidate("Application focus changed. Refresh before preparing another review.");
    });
    const auto outcome=dialog->exec();
    const auto reviewed=dialog?dialog->review():std::optional<diff::OrdinaryRepair>{};
    if(self&&self->ordinary_dialog_==dialog)self->ordinary_dialog_.clear();
    if(dialog)dialog->deleteLater();
    if(!self||outcome!=QDialog::Accepted||!reviewed)return;
    if(!editable()||build_active_||reads_suspended_||loading_||capture_.generation!=generation||capture_.epoch!=epoch||
        displayed_request_!=request||view_->revision()!=view){
        report_problem("The inputs changed and the review was discarded. Prepare the review again.");return;
    }
    session_.apply_ordinary_repair(*reviewed,generation,epoch);
}

void SymbolPage::rebind_reference()
{
    if (!editable()) return;
    QPointer<SymbolPage> self(this);
    const auto generation = capture_.generation, request = displayed_request_;
    QStringList choices;
    std::vector<const diff::Reference*> references;
    for (const auto* candidate : row_references()) {
        const auto& field = *candidate;
        if (field.state == diff::ReferenceState::Accepted && !field.weak_target && !field.no_name && !field.native_id.empty()) {
            references.push_back(&field); choices.push_back(QString("+%1 → %2 %3").arg(field.offset, 0, 16).arg(text(field.target_name), text(field.native_id)));
        }
    }
    if (choices.empty()) { report_problem("No relocation is selected. Select a relocation to change its target."); return; }
    QPointer<QInputDialog> dialog(new QInputDialog(this));
    dialog->setObjectName("diffSelectRelocation");
    dialog->setWindowTitle("Change relocation target");
    dialog->setLabelText("Select a relocation:");
    dialog->setComboBoxItems(choices);
    dialog->setTextValue(choices.front());
    const auto accepted = dialog->exec() == QDialog::Accepted;
    const auto choice = dialog && accepted ? dialog->textValue() : QString{};
    delete dialog.data();
    if (!self || !accepted || !current() || capture_.generation != generation || displayed_request_ != request) return;
    const auto index = choices.indexOf(choice);
    if (index < 0) return;
    const auto id = references[static_cast<std::size_t>(index)]->native_id;
    bool ok = false;
    const auto target = QInputDialog::getText(this, "Change relocation target", "New symbol ID or anchor:CONTRIBUTION_ID (the addend changes so the destination address is unchanged):", QLineEdit::Normal, {}, &ok);
    if (self && ok && current() && capture_.generation == generation && displayed_request_ == request && !target.isEmpty()) session_.rebind(id, utf8(target));
}

QString SymbolPage::weak_declaration_stamp() const
{
    return weak_decisions_stamp()+"|"+QString("%1:%2|").arg(loading_).arg(package_loading_)+
        (base_?text(base_->comparison_identity()):QString{})+"|"+base_problem_;
}
void SymbolPage::review_weak_declaration(StableId declaration,std::optional<std::uint32_t> raw_primary)
{
    if(!weak_declaration_button_->isEnabled())return;
    if(declaration_dialog_){declaration_dialog_->show();declaration_dialog_->raise();return;}
    auto [query,exact]=weak_decision_selection();
    if(query.empty()){report_problem("Enter an object ID or unique name before reviewing a declaration.");return;}
    const auto raw_query=text(query);
    if(raw_query==weak_decision_query_&&!weak_decision_unit_id_.empty()){query=weak_decision_unit_id_;exact=true;}
    const auto stamp=weak_declaration_stamp();
    const auto object=base_;
    weak_declaration_loading_=true;actions();
    QPointer<SymbolPage> self(this);
    session_.read_weak_declaration_unit(query,
        [self,stamp,object,raw_query,declaration=std::move(declaration),raw_primary](DiffUnitCapture capture) mutable {
        if(!self)return;
        self->weak_declaration_loading_=false;self->actions();
        if(stamp!=self->weak_declaration_stamp())return;
        if(!capture.problem.isEmpty()||!capture.unit||!capture.revision.valid()||!capture.image) {
            self->report_problem("Declaration review unavailable: "+
                (capture.problem.isEmpty()?QString("attach the verified original image"):capture.problem));return;
        }
        self->weak_decision_query_=raw_query;self->weak_decision_unit_id_=capture.unit->id;
        const auto generation=capture.generation,epoch=capture.epoch;
        QPointer<WeakDeclarationDialog> dialog=new WeakDeclarationDialog(std::move(capture.revision),
            std::move(capture.image),*object,capture.unit->id,std::move(declaration),raw_primary,self);
        self->declaration_dialog_=dialog;self->weak_declaration_stamp_=stamp;
        connect(&self->session_,&Session::busyChanged,dialog,[dialog](bool busy){
            if(busy&&dialog)dialog->invalidate("A mapping edit started. Close this review and read the inputs again.");
        });
        connect(&self->session_,&Session::infoChanged,dialog,[self,dialog,stamp]{
            if(dialog&&(!self||stamp!=self->weak_declaration_stamp()))
                dialog->invalidate("The mapping changed. Close this review and read the inputs again.");
        });
        connect(dialog,&QDialog::finished,self,[self,dialog,stamp,generation,epoch,object](int outcome){
            const auto review=dialog?dialog->review():std::optional<diff::WeakDeclarationRepair>{};
            if(self&&self->declaration_dialog_==dialog)self->declaration_dialog_.clear();
            if(dialog)dialog->deleteLater();
            if(!self||outcome!=QDialog::Accepted||!review)return;
            if(stamp!=self->weak_declaration_stamp()||self->session_.busy()||
                self->session_.info().generation!=generation||self->package_source()||
                self->view_->source()!=static_cast<int>(DiffTargetSource::Applied)) {
                self->report_problem("The inputs changed and the declaration edit was discarded. Prepare the review again.");return;
            }
            self->session_.apply_weak_declaration_repair(*review,*object,generation,epoch);
        });
        dialog->open();
    },exact);
}

void SymbolPage::choose_field(int row, int column, const diff::Token* token) { view_->choose_field(row, column, token); }
const diff::Reference* SymbolPage::current_field() const { return view_->current_field(); }
void SymbolPage::copy_field(bool address) { view_->copy_field(address); }
void SymbolPage::copy_unified_diff() { view_->copy_unified_diff(); }
void SymbolPage::next_difference(bool forward) { view_->next_difference(forward); }
QStringList SymbolPage::row_lines(int row) const { return view_->row_lines(row); }
void SymbolPage::install_comparison_rows()
{
    if (!result_) return;
    held_rows_ = false;
    name_fix_object_ = path_;
    view_->install(view_frame(), show_padding_->isChecked());
    update_name_fix();
    emit comparisonShown();
}
void SymbolPage::update_data_view() { view_->render_data(); }
} // namespace diffzilla::gui

namespace diffzilla::gui {
FunctionDiffFrame SymbolPage::view_frame() const
{
    FunctionDiffFrame frame{capture_.input,base_input_,result_,mask_binding_,capture_.replicas};
    frame.extent_settled_by_layout = project_row_ && project_row_->facts["extent_settled_by_layout"].toBool();
    if (project_row_) frame.size_missing = project_row_->facts["size_missing"].toObject();
    frame.records=record_comparison_;frame.revision=capture_.revision;frame.generation=capture_.generation;
    if (capture_.source != DiffTargetSource::Package) frame.image = capture_.image;
    if(capture_.revision.valid())frame.toolchain=capture_.revision.toolchain();
    else if(displayed_package_)frame.toolchain=displayed_package_->identity().compiler;
    return frame;
}
}
