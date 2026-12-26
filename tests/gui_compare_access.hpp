#pragma once
// The comparing-window operations used by GUI tests and the capture tool.
// Window classes, construction and signal wiring stay on this side of the seam.
#include "gui_compare_host_fixture.hpp"

#include "gui/window.hpp"
#include "gui/project_scores.hpp"
#include "gui_reachability_probe.hpp"
#include "gui/symbol_page.hpp"
#include "gui/diff_workspace.hpp"
#include "gui/pair_candidate_list.hpp"
#include "gui/diff_rows.hpp"
#include "gui/object_tree_model.hpp"
#include "gui/function_diff_view.hpp"
#include "gui/project_page.hpp"
#include "gui/source_change_watcher.hpp"
#include "gui/linked_exe_page.hpp"
#include <QAction>
#include <QCheckBox>
#include <QComboBox>
#include <QLabel>
#include <QLineEdit>
#include <QMap>
#include <QPointer>
#include <QPixmap>
#ifdef QT_TESTLIB_LIB
#include <QSignalSpy>
#endif
#include <QTableView>
#include <QTimer>
#include <utility>
#include <stdexcept>
#include <future>
namespace diffzilla::testing::compare {
struct WorkerProbe {
    static QString target_text(const diff::Line& line, const diff::Line* other) {
        return gui::DiffDelegate::token_text(line.tokens.front(), line, other);
    }
    template<class Panel> static void coordination_root(Panel& panel,const QString& root) { panel.coordination_root_=root; }
    // As if the last build's command had exited with an error code, for a test that ends a build by hand.
    template<class Panel> static void exit_code_failure(Panel& panel,bool failed) { panel.exit_code_failure_=failed; }
    // As if the last build's command had built this unit; none for the project-wide Build everything.
    template<class Panel> static void built_unit(Panel& panel,std::optional<std::string> unit) { panel.built_unit_=std::move(unit); }
    template<class Criteria> static QMap<QString,QString> audit_criteria(const QString& prefix,const Criteria& c) {
        const auto flag=[](bool value){return value?QString("true"):QString("false");};
        return {{prefix+"/name",flag(c.name)},{prefix+"/mapped_address",flag(c.mapped_address)},
                {prefix+"/data_value",flag(c.data_value)},{prefix+"/addend",flag(c.addend)},
                {prefix+"/storage",flag(c.storage)},{prefix+"/type",flag(c.type)},{prefix+"/relax_externals",flag(c.relax_externals)}};
    }
    static QMap<QString,QString> audit_mapping(const gui::Session& session) {
        const auto& info=session.info();std::size_t complete=0;
        for(const auto& [key,value]:info.diff_configuration.units()){(void)key;complete+=value.complete?1:0;}
        QString pairs;for(const auto& pair:info.diff_configuration.pairs())pairs+=QString::fromStdString(pair.unit+":"+pair.target+":"+pair.base_symbol)+";";
        return {{"mapping/generation",QString::number(info.generation)}, {"mapping/can redo",info.can_redo?"true":"false"},
            {"mapping/can undo",info.can_undo?"true":"false"},{"mapping/dirty",info.dirty?"true":"false"},
            {"mapping/own marks",QString::number(info.diff_configuration.own().size())},
            {"mapping/complete objects",QString::number(complete)},{"mapping/pairs",pairs}};
    }
    static std::optional<std::uint64_t> applied_generation(const gui::SymbolPage& page) {
        if (page.capture_.source == gui::DiffTargetSource::Applied && page.current() && page.view_->rendered_result())
            return page.capture_.generation;
        return std::nullopt;
    }
    static QMap<QString,QString> audit_effects(const gui::SymbolPage& page) {
        auto values=audit_criteria("symbol/request criteria",page.options().criteria);values.insert(audit_mapping(page.session_));
        values["symbol/result source"] = QString::number(static_cast<int>(page.capture_.source));
        values["symbol/result padding rows"] = page.view_->show_padding_ ? "true" : "false";
        values["symbol/result masked"] = page.result_ && page.result_->masked ? "true" : "false";
        values["symbol/request padding policy"] = QString::number(static_cast<int>(page.options().padding));
        values["symbol/render mode"]=QString::number(page.view_->data_.mode->currentIndex());
        values["symbol/render word size"]=QString::number(page.view_->data_.word_size->currentIndex());
        values["symbol/render encoding"]=QString::number(page.view_->data_.encoding->currentIndex());
        values["symbol/render scope"]=QString::number(page.view_->data_.scope->currentIndex());
        values.insert({{"symbol/comparison request",QString::number(page.request_)},
                {"symbol/result generation", QString::number(page.capture_.generation)},
                {"symbol/render request",QString::number(page.view_->view_request_)},
                {"symbol/selected rebuilt name",page.base_input_?QString::fromStdString(page.base_input_->name):QString{}},{"symbol/selected definition",QString::fromStdString(page.selector_)},{"symbol/comparison unit",QString::fromStdString(page.comparison_unit_)},
                {"symbol/comparison object",page.path_},
                {"symbol/PDB override",page.pdb_override_?page.pdb_path_:QString("mapping default")}});return values;
    }
    static QMap<QString,QString> audit_effects(const gui::ProjectPage& page) {
        auto values=audit_criteria("project/request criteria",page.preferences());values.insert(audit_mapping(page.session_));
        values["project/comparison request"]=QString::number(page.request_);
        values["project/input epoch"] = QString::number(page.input_epoch_);
        values["project/run in progress"] = page.run_in_flight() ? "true" : "false";
        values["project/uses saved preferences"] = page.preferences_override_ ? "false" : "true";
        values["project/request input mode"] = page.input_mode_->currentIndex() == 1 ? "single" : "folder";
        values["project/refresh after edits"] = page.automatic_->isChecked() ? "true" : "false";
        values["project/input selectors"] = page.unit_->isEnabled() && page.member_->isEnabled() ? "single" : "folder";
        if (page.frame_) {
            values.insert(audit_criteria("project/result criteria",page.frame_->preferences));
            values["project/result source"] = QString::number(static_cast<int>(page.frame_->capture.source));
            values["project/result masks enabled"] = page.frame_->document["masking"].toObject()["enabled"].toBool() ? "true" : "false";
            values["project/result locate"] = page.frame_->options.locate ? "true" : "false";
            values["project/result type discovery"] = page.frame_->options.discover_type_servers ? "true" : "false";
            values["project/result input scope"] = page.frame_->options.rebuilt_object ? "single" : "folder";
            values["project/result padding policy"] = QString::fromStdString(page.frame_->preferences.padding);
        }
        if (const auto& slot = page.runs_->current; slot && slot->request == page.request_) {
            const auto& options = slot->options;
            values["project/request masks enabled"] = options.masks.value_or(slot->configuration.mask_policy().enabled)
                ? "true" : "false";
            values["project/request locate"] = options.locate ? "true" : "false";
            values["project/request type discovery"] = options.discover_type_servers ? "true" : "false";
            values["project/request padding policy"] = QString::fromStdString(
                options.preferences.value_or(slot->configuration.preferences()).padding);
        } else if (page.frame_) {
            values["project/request masks enabled"] = values["project/result masks enabled"];
            values["project/request locate"] = values["project/result locate"];
            values["project/request type discovery"] = values["project/result type discovery"];
            values["project/request padding policy"] = values["project/result padding policy"];
        }
        return values;
    }
    // True when the last run showed the published results again.
    static bool republished(const gui::ProjectPage& page) {
        const auto& slot = page.runs_->current;
        return slot && slot->republished;
    }
    static std::uint64_t detached_recomparisons(const gui::ProjectScores& scores) { return scores.detached_request_; }
    static std::uint64_t selection_jobs(const gui::ProjectScores& scores) { return scores.selection_request_; }
    static bool selection_jobs_idle(const gui::ProjectScores& scores) { return scores.selections_.empty(); }
    static std::size_t selection_comparisons(const gui::ProjectScores& scores) { return scores.selection_comparisons_.load(); }
    static bool waiting_for_row_capture(const gui::SymbolPage& page, bool by_hand) {
        return page.row_refresh_ && page.row_refresh_->comparison_request == page.request_ && page.row_refresh_->by_hand == by_hand;
    }
    static bool waiting_for_row_render(const gui::SymbolPage& page) { return page.runner_->pending(); }
    static void stop_input_watches(gui::SymbolPage& symbol, gui::ProjectPage& project) {
        symbol.object_watch_.reset(); project.input_watch_.reset();
    }
    static QMap<QString,QString> audit_effects(const gui::LinkedExePage& page) {
        auto values=audit_criteria("linked/request criteria",page.preferences());values.insert(audit_mapping(page.session_));
        values["linked/request source"] = QString::number(page.source_->currentIndex());
        values["linked/request masks enabled"] = !page.ignore_masks_->isChecked() &&
            page.session_.info().diff_configuration.mask_policy().enabled ? "true" : "false";
        values["linked/render padding rows"] = page.show_padding_->isChecked() ? "true" : "false";
        values["linked/request padding policy"] = QString::fromStdString(page.preferences().padding);
        values["linked/request symbol input"] = page.requested_symbol_input_;
        values["linked/request symbol unit"] = page.requested_symbol_unit_;
        values["linked/request rebuilt symbol"] = page.requested_symbol_base_;
        values["linked/artifact epoch"] = QString::number(page.artifact_epoch_);
        values["linked/selected symbol compared"] = page.symbol_frame_ ? "true" : "false";
        if (page.data_mode_chosen_)
            values["linked/symbol request data mode"] = page.data_mode_->currentText();
        for(std::size_t n=0;n<page.rule_boxes_.size();++n)values["linked/request rule/"+QString::fromUtf8(diff_mask_rule_name(static_cast<DiffMaskRule>(n)).data(),qsizetype(diff_mask_rule_name(static_cast<DiffMaskRule>(n)).size()))]=page.rule_boxes_[n]->isChecked()?"true":"false";
        values.insert({{"linked/comparison request",QString::number(page.request_)},
                {"linked/symbol request",QString::number(page.symbol_request_)}});return values;
    }
    static bool discovery_bridge_bound(const gui::ProjectPage& page) {
        return static_cast<bool>(page.bridge_.discover);
    }

    static void empty_type_pdb_override(gui::SymbolPage& page) {
        page.pdb_override_=true;page.pdb_path_.clear();page.update_type_pdb_label();
    }

    static bool highlighted(const gui::DiffDelegate& delegate) {
        return delegate.sides_ != 0 && !delegate.highlight_.isEmpty();
    }
    static std::pair<QPoint, QPoint> instruction_hits(const gui::DiffDelegate& delegate, const QModelIndex& index) {
        const auto rect = delegate.view_.visualRect(index);
        const auto row = delegate.row_layout(QFontMetricsF(gui::ui::code_font()), rect, index.column());
        const auto y = rect.top() + gui::ui::diff_row_height / 2;
        return {{qRound((row.arrow + row.tokens) / 2), y}, {qCeil(row.tokens + 1), y}};
    }
    static void mark_outputs_changed(gui::ProjectPage& page, const QStringList& paths) { page.mark_outputs_changed(paths); }
    static void observe_module_review_work(gui::DiffWorkspace& workspace, std::function<void(bool, bool)> observe) {
        workspace.observe_module_review_work_ = std::move(observe);
    }
    // As if the list warned that the rename is not fully checked: the next Pair and rename original of these rows
    // goes to the worker without a check first.
    static void confirm_rename(gui::DiffWorkspace& workspace, const QJsonObject& rebuilt, const QJsonObject& original,
                               const QString& warning) {
        workspace.pair_list_->set_problem(warning);
        workspace.rename_confirmation_ = gui::DiffWorkspace::RenameConfirmation{rebuilt, original, warning};
    }
    static std::size_t tree_nodes(const gui::ObjectTreeModel& tree) { return tree.node_count_; }
    static void publish_summary(gui::ProjectPage &page, std::shared_ptr<const gui::ImageDiffFrame> frame)
    {
        page.frame_ = std::move(frame);
        const auto scores = page.context_->project_scores();
        scores->cache_frame(page.frame_, &page);
        emit scores->changed();
    }

    static bool current(const gui::ProjectPage& page) { return page.current(); }
    static void cold_image(gui::ProjectContext& context) { context.project_scores()->allow_kept_ = false; }
    static void disable_image_store(gui::ProjectContext& context) { context.project_scores()->use_image_store_ = false; }
    static void write_wait_limit(gui::ProjectContext& context, std::chrono::milliseconds limit) {
        context.project_scores()->write_wait_limit_ = limit;
    }
    static bool remembers_writer(gui::ProjectContext& context, const std::filesystem::path& path) {
        return context.project_scores()->blocked_inputs_.contains(path.lexically_normal());
    }
    // Starts recording how long each part of a Project comparison takes.
    static std::shared_ptr<gui::ProjectRunTimes> time_runs(gui::ProjectPage& page) {
        auto times = std::make_shared<gui::ProjectRunTimes>();
        page.context_->project_scores()->run_times_ = times;
        return times;
    }
    static auto normalization_cache(const gui::ProjectPage& page) { return page.normalization_cache_; }
    static auto comparison_cache(const gui::ProjectPage& page) { return page.comparison_cache_; }
    static void image_source_budget(gui::ProjectPage& page, std::uint64_t budget) {
        page.source_retention_bytes_ = budget;
    }
    static QTableView* view_rows(gui::FunctionDiffView& view) { return view.table_; }
    static gui::DiffModel* view_model(gui::FunctionDiffView& view) { return view.model_; }
    static void delay_render(gui::FunctionDiffView& view, std::shared_future<void> released, std::promise<void>& started) {
        view.view_runner_->submit([released,&started](std::stop_token){started.set_value();released.wait();},[](auto,auto){});
    }
    static const gui::UnitSymbolScores* scores(const gui::SymbolPage& w) { return w.object_scores_.get(); }
    static std::shared_ptr<const diff::NameProposalPlan> names(const gui::SymbolPage& w) { return w.name_proposals_; }
    static std::pair<unsigned,unsigned> score_work(const gui::SymbolPage& w) { return w.object_score_work(); }
    static void before_scores(gui::SymbolPage& w,std::function<void()> hook) { w.before_object_scores(std::move(hook)); }
    static bool has_score_task(const gui::SymbolPage& w) { return static_cast<bool>(w.scores_task_); }
    // Replaces the shown project row without loading it, so a test can show a row that is no longer in its object.
    static void shown_project_row(gui::SymbolPage& w, std::shared_ptr<const gui::ProjectScoreRow> row) { w.project_row_ = std::move(row); }
    static std::shared_ptr<const gui::ProjectScoreRow> project_row(const gui::SymbolPage& w) { return w.project_row_; }
    // The object's scores the page reused from its last row instead of working them out again.
    static std::shared_ptr<const gui::UnitSymbolScores> memo_scores(const gui::SymbolPage& w) { return w.row_scores_memo_.scores; }
    static void delay_comparison(gui::SymbolPage& w,std::shared_future<void> released,std::shared_ptr<std::promise<void>> started) {
        w.runner_->submit([released,started](std::stop_token){started->set_value();released.wait();},[](auto,auto){});
    }
    static void delay_comparison(gui::LinkedExePage& w, std::shared_future<void> released,
                                 std::shared_ptr<std::promise<void>> started) {
        w.symbol_runner_->submit([released, started](std::stop_token){started->set_value(); released.wait();},
                                 [](auto, auto){});
    }
    // Makes the Linked exe page's comparison worker stay busy until `released`, as a long refresh does.
    static void hold_linked_comparison(gui::LinkedExePage& w, std::shared_future<void> released,
                                       std::shared_ptr<std::promise<void>> started) {
        QPointer<gui::LinkedExePage> page(&w);
        w.runner_->submit([released, started](std::stop_token){started->set_value(); released.wait();},
                          [page](auto, auto){ if (page) page->actions(); });
        w.actions();
    }
    // How often the Linked exe page shows a mapped comparison's object progress.
    static void unit_progress_interval(gui::LinkedExePage& w, std::chrono::milliseconds interval) {
        w.unit_progress_interval_ = interval;
    }
    static QString held(const gui::ProjectPage& page) { return page.held_; }
    static bool pending(const gui::ProjectPage& page) { return page.pending_; }
    static bool scores_current(const gui::SymbolPage& w) {
        return w.object_scores_ && w.object_scores_base_ == w.base_
            && w.object_scores_generation_ == w.session_.info().generation;
    }
    static bool idle(const std::unique_ptr<gui::LatestTaskRunner>& r) {return !r || (!r->active()&&!r->pending());}
    static bool idle(const gui::SymbolPage& w) {
        return !w.loading_&&!w.package_loading_&&!w.output_reader_draining_
            &&idle(w.runner_)&&idle(w.base_runner_)&&idle(w.package_runner_)&&idle(w.catalog_runner_)
            &&w.view_->idle()&&idle(w.object_score_runner_)&&idle(w.name_runner_)&&idle(w.provisional_runner_)
            &&(!w.capture_.input || w.reads_suspended_ || w.build_active_ || (w.capture_.generation==w.session_.info().generation&&w.request_==w.displayed_request_));
    }
    static QString state(const gui::SymbolPage& w) {
        return QString("loading=%1 package=%2 draining=%3 suspended=%4 generation=%5/%6 request=%7/%8 runners=%9%10%11%12%13%14%15")
            .arg(w.loading_).arg(w.package_loading_).arg(w.output_reader_draining_).arg(w.reads_suspended_)
            .arg(w.capture_.generation).arg(w.session_.info().generation).arg(w.request_).arg(w.displayed_request_)
            .arg(idle(w.runner_)).arg(idle(w.base_runner_)).arg(idle(w.package_runner_)).arg(idle(w.catalog_runner_))
            .arg(w.view_->idle()).arg(idle(w.object_score_runner_)).arg(w.selector_.empty());
    }
    static bool idle(const gui::ProjectPage& w) {
        return !w.capturing_&&!w.draining_&&!w.delivering_&&!w.drive_queued_
            &&!w.debounce_->isActive()&&idle(w.runner_)&&idle(w.stamp_runner_);
    }
    static QString state(const gui::ProjectPage& w) {
        const auto slot = [](const auto& run) { return !run ? QString("-") : QString("%1/%2%3").arg(run->request).arg(run->input_epoch).arg(run->finished ? "f" : ""); };
        return QString("request=%1 epoch=%2 capturing=%3 pending=%4 debounce=%5 changed=%6 first=%7%8 suspended=%9 drive=%10 runner=%11 stamps=%12 writers=%13 current=%14 background=%15 active=%16 status=%17")
            .arg(w.request_).arg(w.input_epoch_).arg(w.capturing_).arg(w.pending_).arg(w.debounce_->isActive()).arg(w.inputs_changed_)
            .arg(w.open_object_first_).arg(w.open_first_run_).arg(w.suspended_).arg(w.drive_queued_).arg(!idle(w.runner_)).arg(!idle(w.stamp_runner_))
            .arg(w.writer_stamps_.size()).arg(slot(w.runs_->current), slot(w.runs_->background), slot(w.runs_->active), w.status_->text());
    }
    // From here on, a changed file starts no comparison by itself.
    static void hold_automatic_refresh(gui::ProjectPage& page) { page.debounce_->blockSignals(true); }
    static bool store_idle(const gui::ProjectPage& page) { return idle(page.scores_->store_runner_); }
    static const diff::ImageInputSnapshot& focused_inventory(const gui::ProjectScores& scores)
    {
        return scores.focused_inventory_;
    }
    static QTimer& writer_timer(const gui::ProjectPage& page) { return *page.writer_timer_; }
    static gui::FunctionDiffFrame symbol_frame(const gui::FunctionDiffView& view) { return view.frame_; }
    // Whether the page shows the open function compared alone, before its object's comparison replaces it.
    static bool provisional(const gui::SymbolPage& w) { return w.provisional_shown_; }
    // Every cell's text, row by row, as the asm diff shows it.
    static QStringList shown_rows(const gui::FunctionDiffView& view) {
        QStringList rows;
        const auto* model = view.model_;
        for (int row = 0; row < model->rowCount(); ++row) {
            QStringList cells;
            for (int column = 0; column < model->columnCount(); ++column) cells << model->index(row, column).data().toString();
            rows << cells.join('\t');
        }
        return rows;
    }
    static bool writer_idle(const gui::ProjectPage& page) { return idle(page.writer_runner_); }
    static bool idle(const gui::LinkedExePage& w) {
        return !w.capturing_&&!w.debounce_->isActive()&&idle(w.runner_)&&idle(w.symbol_runner_)
            &&idle(w.stamp_runner_)&&idle(w.draft_runner_);
    }
};
enum class Kind { Object, Project, Linked, Original };
// A single page in isolation for tests that exercise page internals or retained
// results from two scopes. Mapper tests use DiffWorkspace.
class PageFixtureHost final : public CompareHost {
public:
    PageFixtureHost(Kind kind, std::shared_ptr<gui::ProjectContext> context,
                    std::function<void(Rva)> navigate, QWidget* parent = nullptr,
                    gui::ImageReviewBridge bridge = {}, std::uint64_t retention = 512ull * 1024 * 1024)
        : CompareHost(parent, Qt::Window)
    {
        setAttribute(Qt::WA_DeleteOnClose);
        auto& session = context->session();
        const auto root = session.info().root;
        switch (kind) {
        case Kind::Object: {
            setObjectName("diffWindow");
            resize(1450, 850);
            auto* page = new gui::SymbolPage(std::move(context), std::move(navigate), *this);
            add_page(*page, page->action_list());
            break;
        }
        case Kind::Project: {
            setObjectName("imageDiffWindow");
            resize(1200, 830);
            if (!bridge.open_row)
                bridge.open_row = [context, navigate, parent](auto row) {
                    auto* host = new PageFixtureHost(Kind::Object, context, navigate, parent);
                    host->findChild<gui::SymbolPage*>()->compare_project_row(std::move(row));
                    host->show();
                };
            auto* page = new gui::ProjectPage(std::move(context), std::move(navigate), *this,
                                                std::move(bridge), retention);
            add_page(*page, page->action_list());
            break;
        }
        case Kind::Linked: {
            setObjectName("linkedDiffWindow");
            resize(1400, 880);
            auto* page = new gui::LinkedExePage(std::move(context), std::move(navigate), *this);
            add_page(*page, page->action_list());
            break;
        }
        case Kind::Original:
            throw std::invalid_argument("Open an original comparison from the mapper.");
        }
        connect(&session, &gui::Session::infoChanged, this, [this, &session, root] {
            if (session.info().root != root) close();
        });
        connect(&session, &gui::Session::reloaded, this, &QWidget::close);
    }

protected:
    void showEvent(QShowEvent* event) override
    {
        CompareHost::showEvent(event);
        if (auto* image = qobject_cast<gui::ProjectPage*>(current_page())) image->shown();
        if (auto* linked = qobject_cast<gui::LinkedExePage*>(current_page())) linked->shown();
    }
    void closeEvent(QCloseEvent* event) override
    {
        if (auto* image = qobject_cast<gui::ProjectPage*>(current_page())) image->closing();
        if (auto* linked = qobject_cast<gui::LinkedExePage*>(current_page())) linked->closing();
        CompareHost::closeEvent(event);
    }
};
class Access {
public:
    Access() = default;
    Access(std::nullptr_t) {}
    Access(const Access& other) : window_(other.window_), kind_(other.kind_) {}
    Access& operator=(const Access& other) { if(this!=&other) { dispose();window_=other.window_;kind_=other.kind_; } return *this; }
    Access(Access&& other) noexcept : window_(other.window_), kind_(other.kind_), owned_(std::exchange(other.owned_,false)) {other.window_.clear();}
    Access& operator=(Access&& other) noexcept { if(this!=&other) { dispose();window_=other.window_;kind_=other.kind_;owned_=std::exchange(other.owned_,false);other.window_.clear(); } return *this; }
    Access(Kind kind, std::shared_ptr<gui::ProjectContext> context, std::function<void(Rva)> navigate,
           QWidget* parent=nullptr, gui::ImageReviewBridge bridge={}, std::uint64_t retention=512ull*1024*1024) : kind_(kind),owned_(true) {
        auto* workspace = new gui::DiffWorkspace(std::move(context), std::move(navigate), qobject_cast<gui::MainWindow*>(parent),
                                                 std::make_shared<gui::ImageReviewBridge>(std::move(bridge)));
        if (parent) QObject::connect(parent, &QObject::destroyed, workspace, [workspace] { delete workspace; });
        window_ = workspace;
        WorkerProbe::image_source_budget(*workspace->project_page(), retention);
        if (kind == Kind::Object)
            workspace->open_mapper_selection({}, {});
        else if (kind == Kind::Linked)
            workspace->set_size(gui::DiffWorkspace::LinkedExe);
    }
    ~Access() { dispose(); }
    static Access existing(QMainWindow* window,Kind kind) { Access value;value.window_=window;value.kind_=kind;return value; }
    Access release() { owned_=false;return *this; }
    explicit operator bool() const {return !window_.isNull();}
    operator QMainWindow*() const {return window_;}
    QMainWindow* operator->() const {return window_;}
    QMainWindow& operator*() const {return *window_;}
    QMainWindow* widget() const {return window_;}
    QMainWindow* data() const {return window_;}
    bool isNull() const {return window_.isNull();}
    void clear() {window_.clear();owned_=false;}
    void destroy() const {delete window_.data();}
    void setAttribute(Qt::WidgetAttribute attribute,bool on=true) const {window_->setAttribute(attribute,on);}
    QMainWindow& surface() const {return *window_;}
    void open_object(const QString& path) const {symbol_page().open_base(path);}
    void open_archive(const QString& path) const {symbol_page().open_archive(path);}
    void open_package(const QString& path) const {symbol_page().open_package(path);}
    void open_type_pdb(const QString& path) const {symbol_page().open_type_pdb(path);}
    void find_type_pdb() const {symbol_page().find_type_pdb();}
    void compare_with(const QString& path,const StableId& id) const {symbol_page().compare_with(path,id);}
    void follow_symbol(const StableId& id,const StableId& unit={}) const {
        if(kind_==Kind::Linked) linked_page().follow_symbol(id);
        else if(auto* workspace=qobject_cast<gui::DiffWorkspace*>(window_.data())) {
            if(workspace->size()==gui::DiffWorkspace::Object)
                workspace->open_mapper_selection(id,unit);
            else
                symbol_page().follow_symbol(id,unit);
        } else symbol_page().follow_symbol(id,unit);
    }
    void set_match_scores(std::shared_ptr<const gui::ReportSymbolScores> scores) const {symbol_page().set_match_scores(std::move(scores));}
    void set_unit_scores(std::shared_ptr<const std::vector<diff::UnitOverview>> scores) const {symbol_page().set_unit_scores(std::move(scores));}
    void set_scores_activity(const QString& text,bool failed=false) const {symbol_page().set_scores_activity(text,failed);}
    void share_raw_names(QAction* action) const {symbol_page().share_raw_names(action);}
    void share_refresh_scores(QAction* action) const {symbol_page().share_refresh_scores(action);}
    void open_input(const QString& path,const QString& unit={},const QString& member={}) const {project_page().open_input(path,unit,member);}
    void open_root(const QString& path) const {project_page().open_root(path);}
    void open_inputs(const QString& image,const QString& map={},const QString& inputs={},const QString& resources={}) const {linked_page().open_inputs(image,map,inputs,resources);}
    bool background_idle() const {
        if(kind_==Kind::Object)return WorkerProbe::idle(symbol_page());
        if(kind_==Kind::Project)return WorkerProbe::idle(project_page());
        if(kind_==Kind::Linked)return WorkerProbe::idle(linked_page());
        return true;
    }
    QTableView* rows() const {return window_->findChild<QTableView*>(kind_==Kind::Object?"diffRows":kind_==Kind::Project?"imageDiffSymbols":kind_==Kind::Linked?"linkedDiffRows":"originalPairRows");}
    QLabel* status() const {return window_->findChild<QLabel*>(kind_==Kind::Object?"diffStatus":kind_==Kind::Project?"imageDiffStatus":kind_==Kind::Linked?"linkedDiffStatus":"originalPairStatus");}
    QString member_tip() const {return window_->findChild<QLabel*>("diffArchiveMember")->toolTip();}
    QTableView* project_rows() const {return window_->findChild<QTableView*>("imageDiffSymbols");}
    QTableView* linked() const {return window_->findChild<QTableView*>("linkedDiffUnits");}
    template<typename T> T findChild(const QString& name={},Qt::FindChildOptions options=Qt::FindChildrenRecursively) const {return window_->findChild<T>(name,options);}
    template<typename T> QList<T> findChildren(const QString& name={},Qt::FindChildOptions options=Qt::FindChildrenRecursively) const {return window_->findChildren<T>(name,options);}
    void show() const {window_->show();} void close() const {window_->close();} void hide() const {window_->hide();}
    void raise() const {window_->raise();} void resize(int w,int h) const {window_->resize(w,h);}
    QPixmap grab(const QRect& rect=QRect(QPoint(0,0),QSize(-1,-1))) const {return window_->grab(rect);}
#define DIFFZILLA_COMPARE_SIGNAL(Type,Method,Member) \
    template<typename... Args> auto on_##Method(Args&&... args) const {return QObject::connect(&Member(),&gui::Type::Method,std::forward<Args>(args)...);}
    DIFFZILLA_COMPARE_SIGNAL(ProjectPage,inputCompared,project_page)
    DIFFZILLA_COMPARE_SIGNAL(ProjectPage,normalizationBoundary,project_page)
    DIFFZILLA_COMPARE_SIGNAL(ProjectPage,inputReused,project_page)
    DIFFZILLA_COMPARE_SIGNAL(ProjectPage,reportReused,project_page)
    DIFFZILLA_COMPARE_SIGNAL(ProjectPage,definitionsReused,project_page)
    DIFFZILLA_COMPARE_SIGNAL(LinkedExePage,unitCompared,linked_page)
    DIFFZILLA_COMPARE_SIGNAL(LinkedExePage,overviewStarted,linked_page)
    DIFFZILLA_COMPARE_SIGNAL(LinkedExePage,unitUpdateQueued,linked_page)
#undef DIFFZILLA_COMPARE_SIGNAL
#ifdef QT_TESTLIB_LIB
#define DIFFZILLA_COMPARE_WATCH(Type,Method,Member) QSignalSpy watch_##Method() const {return QSignalSpy(&Member(),&gui::Type::Method);}
    DIFFZILLA_COMPARE_WATCH(ProjectPage,inputCompared,project_page)
    DIFFZILLA_COMPARE_WATCH(ProjectPage,normalizationBoundary,project_page)
    DIFFZILLA_COMPARE_WATCH(ProjectPage,inputReused,project_page)
    DIFFZILLA_COMPARE_WATCH(ProjectPage,reportReused,project_page)
    DIFFZILLA_COMPARE_WATCH(ProjectPage,definitionsReused,project_page)
    DIFFZILLA_COMPARE_WATCH(LinkedExePage,unitCompared,linked_page)
    DIFFZILLA_COMPARE_WATCH(LinkedExePage,overviewStarted,linked_page)
    DIFFZILLA_COMPARE_WATCH(LinkedExePage,unitUpdateQueued,linked_page)
#undef DIFFZILLA_COMPARE_WATCH
#endif
    gui::SymbolPage& symbol_page() const {check(Kind::Object);return *window_->findChild<gui::SymbolPage*>();}
    gui::ProjectPage& project_page() const {check(Kind::Project);return *window_->findChild<gui::ProjectPage*>();}
    gui::LinkedExePage& linked_page() const {check(Kind::Linked);return *window_->findChild<gui::LinkedExePage*>();}
private:
    void check(Kind expected) const {if(kind_!=expected || !window_)throw std::logic_error("Wrong comparison operation or closed window");}
    void dispose() {if(owned_&&window_)delete window_.data();owned_=false;}
    QPointer<QMainWindow> window_;Kind kind_=Kind::Object;bool owned_=false;
};
inline gui::DiffWorkspace* workspace(const QObject& root) {
    if (const auto* mapper = qobject_cast<const gui::MainWindow*>(&root)) return mapper->comparison_workspace();
    return root.findChild<gui::DiffWorkspace*>();
}
inline Access object(const QObject& root) {return Access::existing(workspace(root),Kind::Object);}
inline Access project(const QObject& root) {return Access::existing(workspace(root),Kind::Project);}
inline Access linked(const QObject& root) {return Access::existing(workspace(root),Kind::Linked);}
// Tests each top-level candidate without searching its descendants.
inline Access original_pair(const QObject& candidate) {
    auto* window=qobject_cast<QMainWindow*>(const_cast<QObject*>(&candidate));
    if(!window||window->objectName()!="originalPairWindow")return {};
    return Access::existing(window,Kind::Original);
}
inline Access new_object(std::shared_ptr<gui::ProjectContext> context,std::function<void(Rva)> navigate,QWidget* parent=nullptr) {Access result(Kind::Object,std::move(context),std::move(navigate),parent);return result.release();}
inline Access new_project(std::shared_ptr<gui::ProjectContext> context,std::function<void(Rva)> navigate,QWidget* parent=nullptr,gui::ImageReviewBridge bridge={},std::uint64_t retention=512ull*1024*1024) {Access result(Kind::Project,std::move(context),std::move(navigate),parent,std::move(bridge),retention);return result.release();}
inline Access new_linked(std::shared_ptr<gui::ProjectContext> context,std::function<void(Rva)> navigate,QWidget* parent=nullptr) {Access result(Kind::Linked,std::move(context),std::move(navigate),parent);return result.release();}
}
