#include "project_summary.hpp"
#include "diff_chrome.hpp"
#include "disclosure.hpp"
#include "object_tree_model.hpp"
#include "object_treemap.hpp"
#include "project_scores.hpp"
#include "theme.hpp"
#include "diffzilla/diff.hpp"
#include <QFrame>
#include <QGridLayout>
#include <QLabel>
#include <QJsonDocument>
#include <QListWidget>
#include <QPainter>
#include <QPushButton>
#include <QProgressBar>
#include <QSet>
#include <QPointer>
#include <algorithm>

namespace diffzilla::gui
{
namespace
{
class SummaryTile final : public QFrame
{
    void paintEvent(QPaintEvent *) override
    {
        QPainter painter(this);
        painter.fillRect(rect(), QColor(ui::colors().panel));
        painter.setPen(QColor(ui::colors().border));
        painter.drawRect(rect().adjusted(0, 0, -ui::border_width, -ui::border_width));
    }
};

struct Figures
{
    qint64 code = 0, exact_code = 0, functions = 0, exact = 0, missing = 0, undefined_score = 0;
    qint64 data = 0, data_exact = 0, data_bytes = 0, missing_data = 0, no_pair = 0, comdats = 0;
    qint64 objects = 0, without_module = 0;
    double matched_code = 0, equal_data = 0;
    bool code_not_built = false;

    void add_figures(const QJsonObject &figures)
    {
        const auto measured = figures["measured"].toObject();
        const auto measured_data = figures["measured_data"].toObject();
        const auto counts = figures["counts"].toObject();
        const auto bytes = measured["code_bytes"].toInteger();
        code += bytes;
        exact_code += measured["exact_code_bytes"].toInteger();
        matched_code += bytes * measured["match_percent"].toDouble() / 100;
        functions += measured["functions"].toInteger();
        code_not_built |= measured["functions"].toInteger() > 0 && !figures["has_compared_code"].toBool(true);
        exact += measured["functions_exact"].toInteger();
        missing += figures["not_in_any_object"].toObject()["functions"].toInteger();
        missing_data += figures["not_in_any_object"].toObject()["data"].toInteger();
        undefined_score += measured["unscored"].toInteger();
        data += measured_data["symbols"].toInteger();
        data_exact += measured_data["exact"].toInteger();
        data_bytes += measured_data["bytes"].toInteger();
        equal_data += measured_data["equal_bytes"].toDouble();
        no_pair += counts["no_pair"].toInteger();
    }
    void add(const QJsonObject &input)
    {
        add_figures(input["figures"].toObject());
        ++objects;
        without_module += input["module_id"].toString().isEmpty();
    }
};

// A share short of the whole never reads 100.00%.
QString percent(double value, qint64 total)
{
    if (!total)
        return QString("\u2014");
    const auto share = std::clamp(100 * value / total, 0.0, 100.0);
    return QString::fromStdString(diff::format_percent(share)) + '%';
}
QString portion(qint64 value, qint64 total)
{
    return QString("%1 of %2").arg(value).arg(total);
}
// The on-disk cause of scores out of date, after any other cause the line gives.
QString changed_on_disk_text(qsizetype changed)
{
    return changed == 0 ? QString{}
        : changed == 1 ? QString(" One object changed on disk. Compare again to update its scores.")
                       : QString(" %1 objects changed on disk. Compare again to update their scores.").arg(changed);
}
struct ListRow
{
    QString name, object, symbol, member;
    double now, was;
    bool out_of_date = false;
};
bool row_matches(const QJsonObject &row, const QString &symbol)
{
    return row["symbol_id"] == symbol || "name:" + row["name"].toString() == symbol ||
           "address:" + QString::number(row["captured_target_rva"].toInteger(-1)) == symbol;
}
void keep_five(std::vector<ListRow> &list, ListRow row, double ListRow::*score)
{
    const auto at = std::ranges::lower_bound(list, row,
        [score](const ListRow &a, const ListRow &b)
        {
            return std::tuple{a.*score, a.object, a.member, a.symbol} <
                   std::tuple{b.*score, b.object, b.member, b.symbol};
        });
    if (at == list.end() && list.size() == 5)
        return;
    list.insert(at, std::move(row));
    if (list.size() > 5)
        list.pop_back();
}
}

struct SummaryFigures
{
    Figures current, old, libraries, linker;
    std::vector<TreemapObject> objects;
    std::vector<ListRow> worse, closest;
    qint64 objects_without_module = 0, extra_comdat_rows = 0;
};

namespace
{
void gather_figures(SummaryFigures &result, const ImageDiffFrame &frame, const QSet<QString> &changed_paths,
                    bool include_objects, const NativeTaskControl &control)
{
    auto &current = result.current;
    auto &old = result.old;
    auto &libraries = result.libraries;
    auto &linker = result.linker;
    auto &objects = result.objects;
    auto &extra_comdat_rows = result.extra_comdat_rows;
    auto &worse = result.worse;
    auto &closest = result.closest;
    QSet<QString> common_symbols;
    const auto inputs = frame.document["inputs"].toArray();
    if (include_objects)
        objects.reserve(inputs.size());
    for (const auto &value : inputs)
    {
        detail::task_checkpoint(&control);
        const auto input = value.toObject();
        const auto origin = parse_module_origin(utf8(input["origin"].toString())).value_or(ModuleOrigin::Object);
        auto &group = origin == ModuleOrigin::Object ? current : origin == ModuleOrigin::Library ? libraries : linker;
        const auto path = input["path"].toString(), member = input["member_identity"].toString();
        auto normalized = path;
        normalized.replace(u'\\', u'/');
        const bool retained_result = input["scores_out_of_date"].toBool();
        const bool out_of_date = changed_paths.contains(normalized) || retained_result;
        const QJsonValue score = input["figures"].toObject()["measured"].toObject()["match_percent"];
        const QJsonValue data_score = input["figures"].toObject()["measured_data"].toObject()["percent"];
        if (include_objects)
        {
            const auto rows = frame.object_rows.constFind({path, member});
            const bool unscored_definition = !score.isDouble() && rows != frame.object_rows.cend() &&
                std::ranges::any_of(*rows, [&](auto index) {
                    const auto state = frame.symbols[index].toObject()["state"].toString();
                    return state == "several-objects" || state == "ambiguous" || state == "numbered";
                });
            objects.push_back({normalized, member,
                               member.isEmpty() ? input["display_path"].toString(normalized) :
                                                  object_display_name(input),
                               input["module_name"].toString(),
                               input["member_identity"].isString() ? input["bytes"].toInteger()
                                  : input["stamp"].toObject()["size"].toInteger(input["bytes"].toInteger()),
                               score.isDouble() ? std::optional(score.toDouble()) : std::nullopt,
                               score.isDouble() && score.toDouble() == 100, out_of_date, input["module_id"].toString(),
                               unscored_definition,
                               input["figures"].toObject()["counts"].toObject()["no_pair"].toInteger() > 0,
                               data_score.isDouble() ? std::optional(data_score.toDouble()) : std::nullopt});
        }
        // An object that is not current counts with its last result. One that never had a result stays out of
        // the scores and the out-of-date count, but is still an object with or without a module.
        if (!input["figures"].isObject()) {
            group.without_module += input["module_id"].toString().isEmpty();
            continue;
        }
        // A retained report can still supply figures while its input is being written. A disk notification
        // alone cannot make an unscored object contribute old scores to the totals.
        if (retained_result || (out_of_date && (score.isDouble() ||
            input["figures"].toObject()["measured_data"].toObject()["percent"].isDouble())))
            ++old.objects;
        group.add(input);
        if (&group != &current)
            continue;
        const auto figures = input["figures"].toObject();
        if (figures["counts"].toObject()["comdat"].toInteger() > 0)
        {
            const auto at = frame.object_rows.constFind({path, member});
            if (at != frame.object_rows.cend())
                for (const auto index : *at)
                {
                    const auto symbol = frame.symbols[index].toObject();
                    if (symbol["comdat"].toBool() && !symbol["symbol_id"].toString().isEmpty())
                    {
                        const auto id = symbol["symbol_id"].toString();
                        extra_comdat_rows += common_symbols.contains(id);
                        common_symbols.insert(id);
                    }
                }
        }
        const auto deltas = out_of_date ? QJsonArray{} : figures["changes_since_last_build"].toArray();
        for (const auto &delta : deltas)
        {
            const auto change = delta.toObject();
            const auto now = change["now"], was = change["was"];
            if (now.isDouble() && was.isDouble() && now.toDouble() < was.toDouble())
                keep_five(worse, {change["name"].toString(), path, change["symbol"].toString(), member,
                                  now.toDouble() - was.toDouble(), was.toDouble()}, &ListRow::now);
        }
        // A comparison replaces the scores of an object that changed on disk. One that is missing has only these.
        if (out_of_date && !retained_result)
            continue;
        for (const auto &candidate_value : figures["closest_to_done"].toArray())
        {
            const auto candidate = candidate_value.toObject();
            const auto match = candidate["match"].toDouble();
            if (match <= 0 || match >= 100)
                continue;
            const auto symbol = candidate["symbol"].toString();
            // The mapping can lose a symbol, or another object can define it, after the last score of a missing object.
            if (retained_result)
            {
                const auto rows = frame.object_rows.constFind({path, member});
                if (rows == frame.object_rows.cend() || std::ranges::none_of(*rows, [&](auto index) {
                        return row_matches(frame.symbols[index].toObject(), symbol);
                    }))
                    continue;
            }
            keep_five(closest, {candidate["name"].toString(), path, symbol, member, -match, 0, retained_result},
                      &ListRow::now);
        }
    }
    result.objects_without_module = current.without_module;
    auto summary = frame.document["summary"].toObject();
    if (summary["measured"].isObject())
    {
            // The project figures already count the selected copy of each COMDAT
            // and include named functions without an object or module.
            Figures project;
            project.add_figures(summary);
            current = project;
            libraries = {};
            linker = {};
            libraries.add_figures(summary["libraries"].toObject());
            linker.add_figures(summary["made_by_the_linker"].toObject());
            current.no_pair = frame.document["workspace"].toObject()["no_pair"].toObject()["count"].toInteger()
                + libraries.no_pair + linker.no_pair;
    }
    current.comdats = common_symbols.size();
}
}

class FunctionsBar final : public QWidget
{
  public:
    explicit FunctionsBar(QWidget *parent) : QWidget(parent) { setFixedHeight(ui::coverage_strip_height); }
    Figures figures;

  private:
    void paintEvent(QPaintEvent *) override
    {
        QPainter painter(this);
        const auto &colors = ui::colors();
        painter.fillRect(rect(), QColor(colors.control));
        if (!figures.functions)
            return;
        const auto exact = static_cast<int>(width() * double(figures.exact) / figures.functions);
        const auto defined = static_cast<int>(width() * double(figures.functions - figures.missing) / figures.functions);
        painter.fillRect(0, 0, exact, height(), QColor(colors.score_full));
        if (defined > exact)
        {
            QLinearGradient ramp(exact, 0, defined, 0);
            ramp.setColorAt(0, QColor(colors.score_ramp_high));
            ramp.setColorAt(1, QColor(colors.score_ramp_low));
            painter.fillRect(QRect(exact, 0, defined - exact, height()), ramp);
        }
        painter.fillRect(defined, 0, width() - defined, height(), QColor(colors.score_missing));
    }
};

ProjectSummary::ProjectSummary(QWidget *parent) : QScrollArea(parent)
{
    setObjectName("workspaceSummary");
    setWidgetResizable(true);
    setFrameShape(QFrame::NoFrame);
    auto *content = new QWidget(this);
    setWidget(content);
    auto *layout = new QVBoxLayout(content);
    layout->setContentsMargins(ui::panel_margins);
    layout->setSpacing(ui::spacing_group);
    empty_ = new QLabel(content);
    empty_->setObjectName("workspaceSummaryEmpty");
    empty_->setTextFormat(Qt::PlainText);
    empty_->setWordWrap(true);
    layout->addWidget(empty_);
    auto *actions = new QHBoxLayout;
    actions->setSpacing(ui::spacing_row);
    settings_ = new QPushButton("Settings\u2026", content);
    import_ = new QPushButton("Import names list\u2026", content);
    import_->setObjectName("workspaceSummaryImport");
    compare_ = new QPushButton("Compare everything", content);
    compare_->setObjectName("workspaceSummaryCompare");
    progress_ = new QProgressBar(content);
    progress_->setObjectName("workspaceSummaryProgress");
    progress_->setAccessibleName("First comparison progress");
    layout->addWidget(progress_);
    connect(settings_, &QPushButton::clicked, this, [this] { if (open_settings) open_settings(); });
    connect(import_, &QPushButton::clicked, this, [this] { if (import_names) import_names(); });
    connect(compare_, &QPushButton::clicked, this, [this] { if (compare_everything) compare_everything(); });
    actions->addWidget(settings_);
    actions->addWidget(import_);
    actions->addWidget(compare_);
    actions->addStretch();
    layout->addLayout(actions);

    results_ = new QWidget(content);
    auto *results = new QVBoxLayout(results_);
    results->setContentsMargins(ui::flush_margins);
    results->setSpacing(ui::spacing_group);
    auto *tiles = new QGridLayout;
    tiles->setSpacing(ui::spacing_row);
    const std::array titles{"Code exact", "Code fuzzy", "Functions exact", "Data",
                            "Objects without a module", "Defined, no score"};
    const std::array names{"summaryCodeExact", "summaryCodeFuzzy", "summaryFunctionsExact", "summaryData",
                           "summaryWithoutModule", "summaryDefinedNoScore"};
    for (int n = 0; n < static_cast<int>(titles.size()); ++n)
    {
        auto *tile = new SummaryTile;
        auto *row = new QVBoxLayout(tile);
        row->setContentsMargins(ui::panel_margins);
        row->setSpacing(ui::spacing_compact);
        row->addWidget(new QLabel(titles[n], tile));
        values_[n] = new QLabel(tile);
        values_[n]->setObjectName(names[n]);
        values_[n]->setWordWrap(true);
        values_[n]->setFont(ui::title_font(values_[n]->font()));
        row->addWidget(values_[n]);
        row->addStretch();
        tiles->addWidget(tile, n / 3, n % 3);
        tiles->setColumnStretch(n % 3, 1);
    }
    results->addLayout(tiles);
    updating_ = new QLabel("Updating figures…", results_);
    updating_->setObjectName("summaryUpdating");
    updating_->hide();
    results->addWidget(updating_);
    filter_count_ = new QLabel(results_);
    filter_count_->setObjectName("summaryFilterCount");
    results->addWidget(filter_count_);
    bar_ = new FunctionsBar(results_);
    bar_->setToolTip("Functions, one each whatever its size: exact, partly matched and not in any object. "
                     "Code exact and Code fuzzy weigh functions by their bytes instead.");
    results->addWidget(bar_);
    legend_ = new QLabel(results_);
    legend_->setObjectName("summaryFunctionsLegend");
    legend_->setWordWrap(true);
    results->addWidget(legend_);
    other_groups_ = new QLabel(results_);
    other_groups_->setTextFormat(Qt::PlainText);
    other_groups_->setWordWrap(true);
    results->addWidget(other_groups_);
    old_scores_ = new QLabel(results_);
    old_scores_->setObjectName("summaryOutOfDate");
    old_scores_->setWordWrap(true);
    ui::set_text_tone(*old_scores_, ui::TextTone::Warning);
    results->addWidget(old_scores_);
    auto *lists = new QHBoxLayout;
    lists->setSpacing(ui::spacing_group);
    const std::array list_titles{"Got worse since the last build", "Closest to done"};
    for (int n = 0; n < 2; ++n)
    {
        auto *column = new QVBoxLayout;
        column->setSpacing(ui::spacing_compact);
        column->addWidget(new QLabel(list_titles[n], results_));
        lists_[n] = new QListWidget(results_);
        lists_[n]->setObjectName(n == 0 ? "summaryGotWorse" : "summaryClosest");
        lists_[n]->setAccessibleName(list_titles[n]);
        lists_[n]->setFixedHeight(ui::result_row_height + ui::spacing_row);
        column->addWidget(lists_[n]);
        column->addStretch();
        lists->addLayout(column, 1);
        connect(lists_[n], &QListWidget::itemActivated, this,
            [this](QListWidgetItem *item) { if (open_symbol) open_symbol(item->data(Qt::UserRole).toJsonObject()); });
    }
    results->addLayout(lists);
    auto *map_panel = new QWidget(results_);
    auto *map_layout = new QVBoxLayout(map_panel);
    map_layout->setContentsMargins(ui::flush_margins);
    map_layout->setSpacing(ui::spacing_row);
    auto *caption = new QLabel("Each box opens one object. Green means its code scores 100%, lighter blue means a higher partial score, grey means it has no code score, and amber means the score is out of date.", map_panel);
    caption->setWordWrap(true);
    map_layout->addWidget(caption);
    treemap_ = new ObjectTreemap(map_panel);
    treemap_->open_object = [this](QString path, QString member) {
        if (open_object)
            open_object(std::move(path), std::move(member));
    };
    map_layout->addWidget(treemap_);
    auto *selected = new ElidedLabel("Point to a box for its object and score.", map_panel);
    map_layout->addWidget(selected);
    treemap_->selection_changed = [selected](const QString& description) {
        selected->setText(description.isEmpty() ? QString("Point to a box for its object and score.") : description);
    };
    auto *toggle = make_disclosure("Objects treemap", "workspaceTreemapToggle", *map_panel, results_);
    results->addWidget(toggle, 0, Qt::AlignLeft);
    results->addWidget(map_panel);
    toggle->setChecked(true);
    layout->addWidget(results_);
    layout->addStretch();
}

void ProjectSummary::refresh(const ObjectTreeFilter &tree, std::shared_ptr<const ImageDiffFrame> frame,
                             const SessionInfo &info, bool running, int completed, int total, const QString& folder_problem)
{
    const bool folder = !info.diff_configuration.rebuilt_root().empty();
    const bool no_names = info.loaded && !info.symbol_count;
    const bool compared = frame && !frame->document["inputs"].toArray().isEmpty();
    const bool empty_folder = folder && frame && frame->options.rebuilt_root && !compared &&
        frame->inventory.empty() && frame->document["rejected_inputs"].toArray().isEmpty();
    const auto message = !folder ? QString("Choose the objects folder in Settings to see how much of the original your objects match.")
                         : no_names ? QString("The Summary compares your objects with named symbols in the original. Import a names list to add names.")
                         : compared ? QString{}
                         : running ? QString("First comparison is running.")
                         : !folder_problem.isEmpty() ? QString("Choose an existing objects folder in Settings, or create the folder shown above. Then press Compare everything.")
                         : empty_folder ? QString("The objects folder has no objects. Build your objects or choose a different folder.")
                         : QString("The Summary shows how much of the original your objects match. Press Compare everything to see project scores.");
    empty_->setText(message);
    empty_->setVisible(!message.isEmpty());
    settings_->setVisible((empty_folder || !folder_problem.isEmpty()) && !running && !compared);
    compare_->setVisible(folder && !no_names && !compared && !running && !empty_folder && folder_problem.isEmpty());
    progress_->setVisible(folder && !compared && !no_names && running);
    progress_->setRange(0, total);
    progress_->setValue(completed);
    import_->setVisible(folder && no_names);
    import_->setEnabled(info.has_image);
    import_->setToolTip(info.has_image ? QString{} : QString("Attach the original before importing a names list."));
    results_->setVisible(compared && !no_names);
    auto &model = *static_cast<ObjectTreeModel *>(tree.sourceModel());
    const auto& score_problem = model.score_problem();
    treemap_->set_scores_out_of_date(!score_problem.isEmpty());
    if (!score_problem.isEmpty()) {
        totals_out_of_date_ = true;
        old_scores_->setText("Totals are out of date. " + score_problem + changed_on_disk_text(model.changed_paths().size()));
        old_scores_->show();
    } else if (totals_out_of_date_) {
        totals_out_of_date_ = false;
        old_scores_->hide();
    }
    refresh_filter_count(tree);
    if (!compared || no_names)
    {
        if (!treemap_->objects().empty())
            treemap_->set_objects({});
        if (!figures_frame_.expired())
        {
            figures_displayed_ = ++figures_request_;
            next_figures_ = {};
            figures_runner_->cancel();
        }
        figures_frame_.reset();
        rendered_frame_.reset();
        updating_->hide();
        return;
    }

    QHash<QString, QString> modules;
    for (const auto &module : info.modules)
        modules.insert(text(module.id), module.name);
    if (module_names_ != modules)
        treemap_->set_module_names(modules);
    module_names_ = std::move(modules);
    if (figures_frame_.lock() == frame && figures_revision_ == model.score_revision())
        return;
    figures_frame_ = frame;
    figures_revision_ = model.score_revision();
    if (!figures_runner_)
        figures_runner_ = std::make_unique<LatestTaskRunner>("project-figures");
    const auto request = ++figures_request_;
    const auto changed = model.changed_paths();
    treemap_->set_changed_paths(changed);
    updating_->setText("Updating figures\u2026");
    updating_->show();
    next_figures_ = [this, frame, source = QPointer<ObjectTreeModel>(&model), request, changed] {
        const bool include_objects = rendered_frame_.lock() != frame;
        auto result = std::make_shared<SummaryFigures>();
        figures_runner_->submit([frame, changed, include_objects, result](std::stop_token stop) {
            NativeTaskControl control;
            control.stop_token = stop;
            gather_figures(*result, *frame, changed, include_objects, control);
        }, [this, frame, source, request, include_objects, result](std::exception_ptr error, auto) {
            if (source && request > figures_displayed_) {
                if (!error) {
                    figures_displayed_ = request;
                    if (include_objects) {
                        treemap_->set_objects(std::move(result->objects));
                        treemap_->set_module_names(module_names_);
                    }
                    rendered_frame_ = frame;
                    present_figures(*result, *frame, source->object_count(), source->score_problem(),
                                    source->changed_paths().size());
                }
                if (request == figures_request_) {
                    if (error) updating_->setText("Could not update figures.");
                    else updating_->hide();
                }
            }
            if (auto next = std::exchange(next_figures_, {})) next();
        });
    };
    if (!figures_runner_->active()) {
        auto next = std::exchange(next_figures_, {});
        next();
    }
}

void ProjectSummary::refresh_filter_count(const ObjectTreeFilter &tree)
{
    filter_count_->setVisible(tree.restricted());
    if (!tree.restricted())
    {
        filter_entries_.reset();
        ++filter_request_;
        if (filter_runner_ && filter_runner_->active())
            filter_runner_->cancel();
        return;
    }
    const auto &model = *static_cast<const ObjectTreeModel *>(tree.sourceModel());
    const auto entries = model.filter_entries();
    if (!entries || (filter_entries_.lock() == entries && filter_query_ == tree.query() &&
                     filter_hide_exact_ == tree.hiding_exact()))
        return;
    filter_entries_ = entries;
    filter_query_ = tree.query();
    filter_hide_exact_ = tree.hiding_exact();
    if (!filter_runner_)
        filter_runner_ = std::make_unique<LatestTaskRunner>("object-filter-count");
    const auto request = ++filter_request_;
    auto count = std::make_shared<qsizetype>(0);
    filter_runner_->submit([entries, query = filter_query_, hide = filter_hide_exact_, count](std::stop_token stop) {
        for (const auto &entry : *entries)
        {
            if (stop.stop_requested())
                return;
            *count += (!hide || !entry.exact) && entry.search.contains(query, Qt::CaseInsensitive);
        }
    }, [this, request, count, total = model.object_count()](std::exception_ptr error, auto) {
        if (!error && request == filter_request_)
            filter_count_->setText(QString("Filter shows %1 of %2 objects").arg(*count).arg(total));
    });
}

void ProjectSummary::present_figures(const SummaryFigures &result, const ImageDiffFrame &frame, qsizetype object_count,
                                     const QString& score_problem, qsizetype changed)
{
    const auto &current = result.current;
    const auto &old = result.old;
    const auto &libraries = result.libraries;
    const auto &linker = result.linker;
    const auto &worse = result.worse;
    const auto &closest = result.closest;
    const auto extra_comdat_rows = result.extra_comdat_rows;
    const auto objects_without_module = result.objects_without_module;
    const auto missing = frame.document["workspace"].toObject()["not_in_any_object"].toObject();
    const bool counted = missing["count"].isDouble();
    // While an outside build writes an object, the run cannot count these; the last count of the same
    // project scope and mapping still stands. The mapping is the captured revision and its source: an unsaved
    // edit changes the revision's generation, not the saved digest.
    const auto missing_key = frame.selection_scope + '\n' +
        (frame.options.rebuilt_root ? QString::fromStdWString(frame.options.rebuilt_root->wstring()) : QString{}) + '\n' +
        QString::number(static_cast<int>(frame.capture.source)) + '\n' + QString::number(frame.capture.generation) +
        '\n' + QString::number(frame.capture.epoch) + '\n' +
        (frame.capture.revision.valid() ? QString::fromStdString(frame.capture.revision.digest()) : QString{});
    if (counted)
        last_missing_ = MissingCount{missing_key, current.missing, current.missing_data};
    const bool writing = !frame.document["writing_inputs"].toArray().isEmpty();
    const auto known = counted ? std::optional<MissingCount>{MissingCount{missing_key, current.missing, current.missing_data}}
        : writing && last_missing_ && last_missing_->key == missing_key ? last_missing_ : std::nullopt;
    values_[0]->setText(percent(current.exact_code, current.code));
    values_[0]->setToolTip("Share of code bytes in exact functions.");
    values_[1]->setText(percent(current.matched_code, current.code));
    values_[2]->setText(portion(current.exact, current.functions) + "\n" + (!known
        ? QString("Not in any object: \u2013")
        : known->functions == 1 ? QString("1 function not in any object")
                                : QString("%1 functions not in any object").arg(known->functions)));
    values_[3]->setText(percent(current.equal_data, current.data_bytes) + "\n" +
                        portion(current.data_exact, current.data) + " data symbols exact");
    values_[3]->setToolTip("Share of equal bytes in all named program data. Data not in any object counts as not equal.");
    values_[4]->setText(portion(objects_without_module, object_count));
    values_[5]->setText(QString::number(current.undefined_score));
    // The bar counts functions, one each whatever its size, so the legend before the first dot says functions.
    legend_->setText(QString("Functions: exact %1  ·  partly matched %2  ·  not in any object %3")
                         .arg(current.exact).arg(current.functions - current.exact - current.missing)
                         .arg(known ? QString::number(known->functions) : QString("–")) +
                     QString("\nData not in any object %1  ·  No pair %2  ·  COMDATs %3 (counted once)  ·  COMDAT copies in objects %4")
                         .arg(known ? QString::number(known->data) : QString("–"))
                         .arg(current.no_pair).arg(current.comdats).arg(extra_comdat_rows));
    const auto build = build_missing_object(frame);
    legend_->setToolTip(counted ? QString{}
        : known && !build.isEmpty() ? "Not in any object is the last count. " + build + " to count these symbols."
        : known ? QString("Not in any object is the last count. An object is being written, so this comparison could not count these symbols.")
        : !build.isEmpty() ? build + " to count these symbols."
                : QString("The count needs a complete project comparison. Choose Compare everything to count these symbols."));
    bar_->figures = current;
    bar_->update();
    QStringList origins;
    // A group none of whose code is in a compared object reads "not built", as in the object tree.
    const auto group_score = [](const Figures &group) {
        return group.code_not_built ? QString("not built") : percent(group.matched_code, group.code);
    };
    if (libraries.functions || libraries.data)
        origins << QString("libraries %1").arg(group_score(libraries));
    if (linker.functions || linker.data)
        origins << QString("made by the linker %1").arg(group_score(linker));
    other_groups_->setText("Code fuzzy: " + origins.join("  ·  "));
    other_groups_->setVisible(!origins.isEmpty());
    totals_out_of_date_ = !score_problem.isEmpty();
    if (totals_out_of_date_) {
        old_scores_->setText("Totals are out of date. " + score_problem + changed_on_disk_text(changed));
        old_scores_->show();
    } else if (old.objects != 0) {
        old_scores_->setText((old.objects == 1 ? QString("Totals include one object with scores out of date.")
                                               : QString("Totals include %1 objects with scores out of date.").arg(old.objects)) +
                             changed_on_disk_text(changed));
        old_scores_->show();
    } else if (changed != 0) {
        old_scores_->setText(changed == 1 ? QString("One object changed on disk. Compare again to check it.")
                                         : QString("%1 objects changed on disk. Compare again to check them.").arg(changed));
        old_scores_->show();
    } else {
        old_scores_->hide();
    }
    for (int n = 0; n < 2; ++n)
    {
        auto *list = lists_[n];
        list->setFixedHeight(static_cast<int>(std::clamp((n == 0 ? worse : closest).size(), std::size_t{1}, std::size_t{5}))
                             * ui::result_row_height + ui::spacing_row);
        const auto position = list->currentRow();
        const auto key = list->currentItem() ? list->currentItem()->data(Qt::UserRole + 1).toStringList() : QStringList{};
        list->clear();
        set_empty_text(*list, n == 0 ? "Nothing got worse since the last build."
                                     : "No function scores between 0% and 100%.");
        for (const auto &entry : n == 0 ? worse : closest)
        {
            const auto score = n == 0 ? entry.was + entry.now : -entry.now;
            auto label = entry.name + "  ·  " + entry.object + "  ·  " + percent(score, 100);
            if (n == 0)
                label += QString(" (was %1)").arg(percent(entry.was, 100));
            if (entry.out_of_date)
                label += "  ·  out of date";
            auto *item = new QListWidgetItem(label, list);
            const QStringList identity{entry.object, entry.member, entry.symbol};
            item->setData(Qt::UserRole + 1, identity);
            if (identity == key)
                list->setCurrentItem(item);
            item->setToolTip(entry.object);
            const auto indices = frame.object_rows.value({entry.object, entry.member});
            for (const auto index : indices)
            {
                const auto row = frame.symbols[index].toObject();
                if (!row_matches(row, entry.symbol))
                    continue;
                item->setData(Qt::UserRole, row);
                break;
            }
            if (n == 0)
                item->setForeground(ui::tone_color(ui::TextTone::Error));
        }
        if (position >= 0 && !list->currentItem() && list->count())
            list->setCurrentRow(std::min(position, list->count() - 1));
    }
}
}
