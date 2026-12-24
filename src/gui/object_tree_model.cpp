#include "object_tree_model.hpp"
#include <QCollator>
#include "diff_chrome.hpp"
#include "project_scores.hpp"
#include "theme.hpp"
#include "diffzilla/diff.hpp"
#include <QJsonArray>
#include <QJsonDocument>
#include <QPainter>
#include <QPixmap>
#include <algorithm>
#include <map>
#include <utility>
namespace diffzilla::gui
{
const QCollator& object_name_order()
{
    static const auto collator = [] {
        const QLocale locale;
        QCollator names(locale.language() == QLocale::C ? QLocale(QLocale::English) : locale);
        names.setCaseSensitivity(Qt::CaseInsensitive);
        names.setNumericMode(true);
        return names;
    }();
    return collator;
}
namespace
{
// A score short of 100 never reads 100.00%.
QString tree_percent(double value)
{
    return QString::fromStdString(diff::format_percent(std::clamp(value, 0.0, 100.0))) + '%';
}
QString archive_name(QStringView path)
{
    const auto separator = std::max(path.lastIndexOf(u'/'), path.lastIndexOf(u'\\'));
    return path.sliced(separator + 1).toString();
}

QString member_name(const QJsonObject &input, QString member)
{
    if (const auto name = input[QLatin1StringView("member_name")].toString(); !name.isEmpty())
        return name;
    if (member.startsWith(QLatin1StringView("name:")))
        member.remove(0, 5);
    return member;
}
}
QString object_display_name(const QJsonObject &input)
{
    const auto path = input[QLatin1StringView("display_path")].toString(input[QLatin1StringView("path")].toString());
    const auto member = input[QLatin1StringView("member_identity")].toString();
    return member.isEmpty() ? input[QLatin1StringView("object_display")].toString(path)
                            : archive_name(path) + " (" + member_name(input, member) + ")";
}
ObjectTreeModel::ObjectTreeModel(QObject *parent) : QAbstractItemModel(parent), root_(std::make_unique<Node>()) {}
ObjectTreeModel::~ObjectTreeModel() = default;
ObjectTreeModel::Node *ObjectTreeModel::append(Node &parent, QString name, int kind, QString path)
{
    constexpr std::size_t block_size = 1024;
    if (node_count_ % block_size == 0)
        node_blocks_.push_back(std::make_unique<Node[]>(block_size));
    auto *item = &node_blocks_.back()[node_count_++ % block_size];
    item->parent = &parent;
    item->row = static_cast<int>(parent.children.size());
    item->name = std::move(name);
    item->kind = kind;
    item->path = std::move(path);
    item->search = item->path.isEmpty() ? item->name : item->path;
    parent.children.push_back(item);
    return item;
}
void ObjectTreeModel::set_frame(std::shared_ptr<const ImageDiffFrame> frame)
{
    beginResetModel();
    setProperty("appliedComparison", frame && frame->capture.source == DiffTargetSource::Applied);
    root_ = std::make_unique<Node>();
    overlays_.clear();
    overlay_nodes_.clear();
    node_blocks_.clear();
    node_count_ = 0;
    paths_.clear();
    file_nodes_.clear();
    changed_paths_.clear();
    ++score_revision_;
    auto filter_entries = std::make_shared<std::vector<FilterEntry>>();
    QSet<QString> changed;
    auto *project = append(*root_, "Project", 0);
    QHash<QString, Node *> folders;
    QHash<QPair<Node *, QString>, Node *> archives;
    if (frame)
    {
        const auto summary = frame->document[QLatin1StringView("summary")].toObject();
        const auto read_figures = [](Node &node, const QJsonObject &figures)
        {
            const QJsonValue score = figures[QLatin1StringView("measured")].toObject()[QLatin1StringView("match_percent")];
            node.score = score.isDouble() ? std::optional(score.toDouble()) : std::nullopt;
            node.may_change = figures[QLatin1StringView("may_change")].toInteger();
        };
        read_figures(*project, summary);
        const auto inputs = frame->document[QLatin1StringView("inputs")].toArray();
        const bool has_compared_objects = !inputs.isEmpty();
        project->project_scope = summary[QLatin1StringView("figures_scope")] == "project" &&
            (has_compared_objects || (summary[QLatin1StringView("complete")].toBool(true) &&
            summary[QLatin1StringView("not_in_any_object")].toObject()[QLatin1StringView("complete")].toBool(true)));
        auto *libraries = append(*root_, "Libraries", 3);
        auto *linker = append(*root_, "Made by the linker", 4);
        // A group none of whose code is in a compared object reads "not built", not a score of 0%.
        const auto read_group = [&](Node &node, const QJsonObject &figures)
        {
            read_figures(node, figures);
            const auto measured = figures[QLatin1StringView("measured")].toObject();
            if (measured[QLatin1StringView("functions")].toInteger() > 0 &&
                !figures[QLatin1StringView("has_compared_code")].toBool(true))
            {
                node.score.reset();
                node.state = QStringLiteral("not-built");
            }
        };
        read_group(*libraries, summary[QLatin1StringView("libraries")].toObject());
        read_group(*linker, summary[QLatin1StringView("made_by_the_linker")].toObject());
        libraries->project_scope =
            project->project_scope &&
            (has_compared_objects || summary[QLatin1StringView("libraries")].toObject()[QLatin1StringView("complete")].toBool(true));
        linker->project_scope =
            project->project_scope &&
            (has_compared_objects || summary[QLatin1StringView("made_by_the_linker")].toObject()[QLatin1StringView("complete")].toBool(true));
        filter_entries->reserve(inputs.size());
        paths_.reserve(inputs.size());
        folders.reserve(inputs.size() / 8 + 1);
        QString last_directory;
        Node *last_folder = project;
        for (const auto &value : inputs)
        {
            const auto input = value.toObject();
            auto path = input[QLatin1StringView("path")].toString();
            if (path.contains(u'\\'))
                path.replace(u'\\', u'/');
            const auto member = input[QLatin1StringView("member_identity")].toString();
            auto *folder = project;
            const auto display = input[QLatin1StringView("display_path")].toString(path);
            const auto origin =
                static_cast<int>(parse_module_origin(utf8(input[QLatin1StringView("origin")].toString()))
                                     .value_or(ModuleOrigin::Object));
            if (origin != static_cast<int>(ModuleOrigin::Object) && origin != static_cast<int>(ModuleOrigin::Library))
                folder = linker;
            else if (origin == static_cast<int>(ModuleOrigin::Library) || !member.isEmpty())
                folder = libraries;
            if (!member.isEmpty())
            {
                const auto key = QPair{folder, path};
                auto archive = archives.find(key);
                if (archive == archives.end())
                    archive = archives.insert(key, append(*folder, archive_name(display), 1, path));
                folder = archive.value();
            }
            else if (folder == project)
            {
                const auto slash = display.lastIndexOf('/');
                const auto directory = QStringView(display).first(slash + 1);
                if (directory == last_directory)
                    folder = last_folder;
                else
                {
                    QString prefix;
                    qsizetype start = 0;
                    while (start < directory.size())
                    {
                        const auto end = directory.indexOf('/', start);
                        if (end < 0)
                            break;
                        const auto part = directory.sliced(start, end - start);
                        start = end + 1;
                        if (part.isEmpty())
                            continue;
                        prefix += part;
                        prefix += u'/';
                        auto found = folders.find(prefix);
                        if (found == folders.end())
                            found = folders.insert(prefix, append(*folder, part.toString(), 1, prefix));
                        folder = found.value();
                    }
                    last_directory = directory.toString();
                    last_folder = folder;
                }
            }
            const auto label = member.isEmpty() ? display.mid(display.lastIndexOf('/') + 1) : member_name(input, member);
            auto *object = append(*folder, label, 2, path);
            object->display_path = member.isEmpty() ? display : object_display_name(input);
            if (object->display_path != path)
                object->search += " " + object->display_path;
            object->member = member;
            const auto figures = input[QLatin1StringView("figures")].toObject();
            object->exact = input[QLatin1StringView("exact")].toBool();
            if (!member.isEmpty())
                file_nodes_[path].append(object);
            const auto original = figures[QLatin1StringView("first_original_rva")];
            if (original.isDouble())
                object->original = original.toInteger();
            object->input = input;
            if (!frame->object_search.isEmpty())
                object->search += frame->object_search.value(path + QChar(0) + member);
            paths_.insert(QPair{path, member}, object);
            object->filter_index = filter_entries->size();
            filter_entries->push_back({object->search, object->exact});
        }
        for (const auto &value :
             frame->document[QLatin1StringView("workspace")].toObject()[QLatin1StringView("fixed_modules")].toArray())
        {
            const auto module = value.toObject();
            auto *row =
                append(module[QLatin1StringView("origin")] == "library" ? *libraries : *linker,
                       module[QLatin1StringView("name")].toString(), 5, module[QLatin1StringView("path")].toString());
            row->state = module[QLatin1StringView("state")].toString();
            row->search += " " + module[QLatin1StringView("name")].toString();
        }
    }
    else
    {
        append(*root_, "Libraries", 3);
        append(*root_, "Made by the linker", 4);
    }
    append(*root_, "Not in any object", 6);
    append(*root_, "Linked exe", 7);
    for (const auto &key : acknowledged_)
    {
        const auto path = key.section(QChar(0), 0, 0), member = key.section(QChar(0), 1, 1);
        if (auto *node = paths_.value(QPair{path, member}))
        {
            read_details(*node);
            if (!node->change_key.isEmpty())
                changed.insert(acknowledgement_key(*node));
        }
    }
    acknowledged_.intersect(changed);
    const std::function<void(Node &)> order = [&](Node &node)
    {
        for (auto &child : node.children)
        {
            order(*child);
            node.original = std::min(node.original, child->original);
        }
    };
    order(*root_);
    filter_entries_ = std::move(filter_entries);
    endResetModel();
}
void ObjectTreeModel::set_overlays(const std::vector<std::shared_ptr<const ImageDiffFrame>>& frames)
{
    if (overlays_ == frames)
        return;
    overlays_ = frames;
    auto replaced = std::exchange(overlay_nodes_, {});
    const auto reset_details = [](Node& node) {
        node.details_ready = node.score_ready = false;
        node.change = 0;
        node.change_key.clear();
        node.exact = node.input["exact"].toBool();
    };
    for (auto* node : replaced) {
        node->input = std::exchange(node->project_input, {});
        reset_details(*node);
    }
    for (auto at = overlays_.rbegin(); at != overlays_.rend(); ++at) {
        const auto& overlay = *at;
        const auto scope = overlay->document["comparison_scope"].toObject();
        const auto inputs = overlay->document["inputs"].toArray();
        for (const auto& value : inputs) {
            auto input = value.toObject();
            if (input["path"] != scope["path"] || input["member_identity"].toString() != scope["member_identity"].toString())
                continue;
            if (!scope["peer_inventory_complete"].toBool(true))
                input["scores_out_of_date"] = true;
            const auto path = input["path"].toString().replace(u'\\', u'/');
            auto* node = paths_.value({path, input["member_identity"].toString()});
            if (!node && overlay->options.focus_object &&
                path == text(overlay->options.focus_object->first))
                node = paths_.value({path, text(overlay->options.focus_object->second)});
            if (!node)
                continue;
            if (node->project_input.isEmpty()) {
                node->project_input = node->input;
                overlay_nodes_.push_back(node);
            }
            node->input = input;
            reset_details(*node);
            if (std::ranges::find(replaced, node) == replaced.end())
                replaced.push_back(node);
        }
    }
    if (replaced.empty())
        return;
    auto entries = std::make_shared<std::vector<FilterEntry>>(*filter_entries_);
    for (auto* node : replaced)
        (*entries)[node->filter_index].exact = node->exact;
    filter_entries_ = std::move(entries);
    emit_rows_changed(replaced);
}
void ObjectTreeModel::emit_rows_changed(const std::vector<Node *> &nodes, const QList<int> &roles)
{
    std::map<Node *, std::pair<Node *, Node *>> spans;
    for (auto *node : nodes) {
        auto [at, inserted] = spans.try_emplace(node->parent, node, node);
        if (!inserted) {
            if (node->row < at->second.first->row) at->second.first = node;
            if (node->row > at->second.second->row) at->second.second = node;
        }
    }
    for (const auto &[parent, span] : spans)
        emit dataChanged(createIndex(span.first->row, 0, span.first), createIndex(span.second->row, 1, span.second), roles);
}

void ObjectTreeModel::read_score(Node &node) const
{
    if (node.kind != 2 || node.score_ready)
        return;
    node.score_ready = true;
    const auto figures = node.input[QLatin1StringView("figures")].toObject();
    const QJsonValue score = figures[QLatin1StringView("measured")].toObject()[QLatin1StringView("match_percent")];
    node.score = score.isDouble() ? std::optional(score.toDouble()) : std::nullopt;
    node.may_change = figures[QLatin1StringView("may_change")].toInteger();
}
void ObjectTreeModel::read_details(Node &node) const
{
    if (node.kind != 2 || node.details_ready)
        return;
    node.details_ready = true;
    read_score(node);
    auto *object = &node;
    const auto &input = node.input;
    const auto figures = input[QLatin1StringView("figures")].toObject();
    object->state = input[QLatin1StringView("code_state")].toString(input[QLatin1StringView("state")].toString());
    object->id = input[QLatin1StringView("object_key")].toString();
    object->module = input[QLatin1StringView("module_id")].toString();
    object->unit = input[QLatin1StringView("unit_id")].toString();
    object->done = input[QLatin1StringView("unit_complete")].toBool();
    for (const auto &delta : figures[QLatin1StringView("changes_since_last_build")].toArray())
    {
        const auto change = delta.toObject();
        if (change[QLatin1StringView("now")].isDouble() && change[QLatin1StringView("was")].isDouble() &&
            change[QLatin1StringView("now")] != change[QLatin1StringView("was")])
        {
            const int direction =
                change[QLatin1StringView("now")].toDouble() < change[QLatin1StringView("was")].toDouble() ? -1 : 1;
            if (object->change != -1)
                object->change = direction;
        }
    }
    if (object->change)
    {
        object->change_key = input[QLatin1StringView("sha256")].toString();
        if (!acknowledged_.isEmpty())
        {
            const auto key = acknowledgement_key(*object);
            if (acknowledged_.contains(key))
                object->change = 0;
        }
    }
}
QModelIndex ObjectTreeModel::index(int row, int column, const QModelIndex &parent) const
{
    if (row < 0 || column < 0 || column >= 2 || (parent.isValid() && parent.column() != 0))
        return {};
    auto *node = parent.isValid() ? static_cast<Node *>(parent.internalPointer()) : root_.get();
    return row < static_cast<int>(node->children.size()) ? createIndex(row, column, node->children[row])
                                                         : QModelIndex{};
}
QModelIndex ObjectTreeModel::parent(const QModelIndex &index) const
{
    if (!index.isValid())
        return {};
    auto *p = static_cast<Node *>(index.internalPointer())->parent;
    return p == root_.get() ? QModelIndex{} : createIndex(p->row, 0, p);
}
int ObjectTreeModel::rowCount(const QModelIndex &index) const
{
    if (index.isValid() && index.column() != 0)
        return 0;
    return static_cast<int>(
        (index.isValid() ? static_cast<Node *>(index.internalPointer()) : root_.get())->children.size());
}
QVariant ObjectTreeModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid())
        return {};
    auto &n = *static_cast<Node *>(index.internalPointer());
    if (role == PathRole)
        return n.path;
    if (role == MemberRole)
        return n.member;
    if (role == KindRole)
        return n.kind;
    if (role == SearchRole)
        return n.search;
    if (role == DisplayPathRole)
        return n.display_path.isEmpty() ? n.path : n.display_path;
    if (role == KeyRole)
        return QString::number(n.kind) + QChar(0) + n.path + QChar(0) + n.member;
    if (role == ExactRole)
        return n.exact;
    if (role == FactsRole)
        return n.input;
    const bool overlay = !n.project_input.isEmpty();
    const bool changed = (!overlay && n.changed) || n.input["scores_out_of_date"].toBool();
    const bool stale_scope = !score_problem_.isEmpty() && !overlay && (!project_only_stale_ || n.kind != 2);
    if (role == OutOfDateRole) {
        read_details(n);
        return changed || (stale_scope && (n.score || n.state == "no-code"));
    }
    if (role == ScoreRole)
    {
        read_score(n);
        return ((n.kind == 0 || n.kind == 3 || n.kind == 4) && !n.project_scope) || !n.score ? QVariant{}
                                                                                             : QVariant(*n.score);
    }
    if (role == OriginalRole)
        return n.original;
    if (role == Qt::EditRole)
        return n.name;
    read_details(n);
    const bool score_stale = stale_scope && (n.score || n.state == "no-code");
    const auto done = [&] {
        if (n.kind == 2 && !n.unit.isEmpty() && property("appliedComparison").toBool()) {
            const auto completed = property("liveCompletedUnits");
            if (completed.isValid())
                return completed.value<QSet<QString>>().contains(n.unit);
        }
        return n.done;
    };
    if (role == DoneRole)
        return done();
    if (role == ModuleRole)
        return n.module;
    if (role == UnitRole)
        return n.unit;
    if (role == IdRole)
        return n.id;
    if (role == Qt::DecorationRole && index.column() == 1 && (score_stale || changed || n.may_change > 0))
    {
        QPixmap dot(ui::icon_size, ui::icon_size);
        QColor clear = ui::colors().window;
        clear.setAlpha(0);
        dot.fill(clear);
        QPainter painter(&dot);
        painter.setPen(Qt::NoPen);
        painter.setBrush(QColor(ui::colors().warning));
        painter.drawEllipse(QPointF(dot.width() / 2.0, dot.height() / 2.0), ui::uncertain_mark_radius,
                            ui::uncertain_mark_radius);
        return dot;
    }
    if (role == Qt::ToolTipRole && n.input.contains("writing_problem"))
        return n.input[QLatin1StringView("writing_problem")].toString();
    if (role == Qt::ToolTipRole && index.column() == 1 && score_stale)
        return score_problem_;
    if (role == Qt::ToolTipRole && n.kind == 7 && !linked_.isEmpty())
        return QString("Linked exe: %1").arg(linked_);
    if (role == Qt::ToolTipRole && n.kind == 6 && n.name == "Not in any object")
        return QStringLiteral("These symbols are left out of the score.");
    if (role == Qt::ToolTipRole)
        return (!n.member.isEmpty()        ? n.path + " (" + n.name + ")"
                : n.path.isEmpty()         ? n.name
                : n.display_path.isEmpty() ? n.path
                                           : n.display_path) +
               (done() ? QString(" · Marked done") : QString{}) +
               ((changed || score_stale) ? QString(" · score out of date") : QString{});
    if (role == Qt::ForegroundRole && index.column() == 1 && (score_stale || changed || n.input.contains("writing_problem")))
        return ui::tone_color(ui::TextTone::Warning);
    if (role == Qt::ForegroundRole && index.column() == 1 && n.score &&
        !((n.kind == 0 || n.kind == 3 || n.kind == 4) && !n.project_scope))
        return ui::tone_color(score_tone(*n.score));
    if (role == Qt::DisplayRole)
    {
        if (index.column() == 0)
            return (done() ? QString("✓ ") : QString{}) + n.name +
                   (n.change < 0   ? QString(" ▼")
                    : n.change > 0 ? QString(" ▲")
                                   : QString{});
        if (n.kind == 7)
            return {};
        if ((n.kind == 0 || n.kind == 3 || n.kind == 4) && !n.project_scope)
            return QString("not compared");
        if (n.kind == 5 || ((n.kind == 3 || n.kind == 4) && n.state == "not-built"))
            return n.state == "not-built" ? QString("not built") : QString("no object");
        if (n.input.contains("writing_problem") && !n.score)
            return input_problem_label(n.input);
        if (n.state == "no-code") {
            const auto score = n.input["data"];
            return score.isDouble() ? QString("No code · Data %1").arg(tree_percent(score.toDouble()))
                                    : QString("no code");
        }
        return n.score ? tree_percent(*n.score) : QString{};
    }
    return {};
}
QVariant ObjectTreeModel::headerData(int column, Qt::Orientation orientation, int role) const
{
    return orientation == Qt::Horizontal && role == Qt::DisplayRole ? QVariant(column ? "Code fuzzy" : "Object")
                                                                    : QVariant{};
}
QModelIndex ObjectTreeModel::find(const QString &path, const QString &member) const
{
    const auto *n = paths_.value(QPair{QString(path).replace('\\', '/'), member});
    return n ? createIndex(n->row, 0, const_cast<Node *>(n)) : QModelIndex{};
}
QString ObjectTreeModel::acknowledgement_key(const Node &node)
{
    return node.path + QChar(0) + node.member + QChar(0) + node.change_key + QChar(0) +
           (node.score ? QString::number(*node.score, 'g', 17) : QString{});
}
void ObjectTreeModel::acknowledge(const QModelIndex &index)
{
    if (!index.isValid())
        return;
    auto *node = static_cast<Node *>(index.internalPointer());
    read_details(*node);
    if (node->change)
    {
        acknowledged_.insert(acknowledgement_key(*node));
        node->change = 0;
        emit dataChanged(index, index.siblingAtColumn(1));
    }
}
void ObjectTreeModel::set_linked(const QString &value)
{
    if (linked_ == value)
        return;
    linked_ = value;
    const auto row = index(rowCount() - 1, 0);
    emit dataChanged(row, row, {Qt::ToolTipRole});
}
void ObjectTreeModel::set_changed(const QStringList &paths)
{
    std::vector<Node *> marked;
    const auto mark = [this, &marked](Node *node)
    {
        if (node->changed)
            return;
        node->changed = true;
        if (!changed_paths_.contains(node->path))
        {
            changed_paths_.insert(node->path);
            ++score_revision_;
        }
        marked.push_back(node);
    };
    for (const auto &path : paths)
    {
        if (auto *node = paths_.value(QPair{path, QString{}}))
            mark(node);
        for (auto *node : file_nodes_.value(path))
            mark(node);
    }
    emit_rows_changed(marked, {Qt::DisplayRole, Qt::DecorationRole, Qt::ToolTipRole, OutOfDateRole});
}
ObjectTreeFilter::ObjectTreeFilter(QObject *parent) : QSortFilterProxyModel(parent)
{
    setRecursiveFilteringEnabled(true);
    setDynamicSortFilter(true);
}
void ObjectTreeFilter::set_query(QString query)
{
    beginFilterChange();
    query_ = std::move(query);
    endFilterChange();
}
void ObjectTreeFilter::hide_exact(bool hide)
{
    beginFilterChange();
    hide_ = hide;
    endFilterChange();
}
void ObjectTreeFilter::set_order(int order)
{
    order_ = order;
    invalidate();
    sort(0);
}
bool ObjectTreeFilter::filterAcceptsRow(int row, const QModelIndex &parent) const
{
    const auto item = sourceModel()->index(row, 0, parent);
    const auto kind = item.data(ObjectTreeModel::KindRole).toInt();
    if (kind >= 3 || kind == 0)
        return true;
    if (kind == 1)
        return false;
    if (hide_ && kind == 2 && item.data(ObjectTreeModel::ExactRole).toBool())
        return false;
    return !query_.isEmpty() ? item.data(ObjectTreeModel::SearchRole).toString().contains(query_, Qt::CaseInsensitive)
                             : true;
}
bool ObjectTreeFilter::lessThan(const QModelIndex &a, const QModelIndex &b) const
{
    const auto ak = a.data(ObjectTreeModel::KindRole).toInt(), bk = b.data(ObjectTreeModel::KindRole).toInt();
    if (!a.parent().isValid() || ak != bk)
        return a.row() < b.row();
    if (order_ == 1)
        return a.data(ObjectTreeModel::ScoreRole).toDouble() < b.data(ObjectTreeModel::ScoreRole).toDouble();
    if (order_ == 2)
        return object_name_order().compare(a.data(Qt::EditRole).toString(), b.data(Qt::EditRole).toString()) < 0;
    const auto av = a.data(ObjectTreeModel::OriginalRole).toLongLong(),
               bv = b.data(ObjectTreeModel::OriginalRole).toLongLong();
    return av == bv ? a.row() < b.row() : av < bv;
}
} // namespace diffzilla::gui
