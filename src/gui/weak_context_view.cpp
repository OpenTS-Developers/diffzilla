#include "project_data_problem.hpp"
#include "weak_context_view.hpp"
#include "diff_chrome.hpp"
#include "theme.hpp"
#include <QAbstractTableModel>
#include <QHeaderView>
#include <QPlainTextEdit>
#include <QSplitter>
#include <QStringList>
#include <QTableView>
#include <QVBoxLayout>
#include <set>
namespace diffzilla::gui
{
namespace
{
QString text(std::string_view s) { return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size())); }
QString bounded(const QString& value, qsizetype limit = 512)
{
    return value.size() <= limit ? value : value.left(limit) + QStringLiteral("…");
}
QString scope(FoldSourceContext c)
{
    switch (c) {
    case FoldSourceContext::Canonical:
        return "Mapping field";
    case FoldSourceContext::Member:
        return "Member default in this object";
    case FoldSourceContext::Emission:
        return "This emitted occurrence";
    }
    return "Unknown";
}
QString expression(const diff::WeakDecisionEffect& e, bool after, const WeakContextNames* names)
{
    const auto& v = after ? e.after : e.before;
    const auto& intent = after ? e.after_intent : e.before_intent;
    const auto& problem = after ? e.after_intent_problem : e.before_intent_problem;
    const auto issue = problem.empty() ? QString{} : "; unavailable: " + text(problem);
    if (!v.projection.empty())
        return text(v.weak_name) + " -> " + text(v.fallback_name) +
               QString(" + (%1); search %2 [%3]").arg(v.addend).arg(v.search).arg(text(v.projection)) + issue;
    const bool logical = intent && intent->kind == detail::ReferenceIntentKind::LogicalMember;
    QString result;
    if (logical)
        result =
            "Folded [" + text(intent->target) + "] " + text(intent->name) +
            QString(" + (%1); original [%2] + (%3)")
                .arg(QString::number(intent->addend), text(e.original.target_id), QString::number(e.original.addend));
    else
        result = "Mapping target [" + text(e.original.target_id) + "]";
    if (names && !logical)
        if (const auto at = names->symbols.find(e.original.target_id); at != names->symbols.end())
            result += " " + text(at->second);
    if (!logical)
        result += QString(" + (%1)").arg(e.original.addend);
    if (!logical && !e.original.alias_id.empty()) {
        result += "; library alias [" + text(e.original.alias_id) + "]";
        if (names)
            if (const auto at = names->aliases.find(e.original.alias_id); at != names->aliases.end())
                result += " " + text(at->second);
    }
    if (e.ordinary_choice && !logical) {
        result += "; folded [" + text(e.ordinary_choice->target_member_id) + "]";
        if (names)
            if (const auto at = names->members.find(e.ordinary_choice->target_member_id); at != names->members.end())
                result += " " + text(at->second);
    }
    result += v.ordinary_override.empty()
                  ? "; no scoped override"
                  : "; saved not-weak decision [" + text(v.ordinary_override) + "] from " + scope(v.decision_context) +
                        (v.decision_source.empty() ? QString{} : " [" + text(v.decision_source) + "]");
    return result + issue;
}
} // namespace
std::shared_ptr<const WeakContextNames> weak_context_names(const ProjectReadView& model,
                                                           std::span<const diff::WeakDecisionEffect> effects,
                                                           const NativeTaskControl* control)
{
    auto names = std::make_shared<WeakContextNames>();
    names->image_base = model.image().image_base;
    std::size_t visits = 0, bytes = sizeof(WeakContextNames);
    const auto step = [&] {
        detail::task_checkpoint(control);
        if (++visits > 4000000)
            throw ValidationError("This review needs more name lookups than the limit allows.");
    };
    const auto charge = [&](std::size_t amount) {
        constexpr std::size_t limit = 64ull * 1024 * 1024;
        if (amount > limit || bytes > limit - amount)
            throw ValidationError("The names needed for this review exceed its memory limit.");
        bytes += amount;
    };
    std::set<std::string_view> symbols, members, emissions;
    const auto want = [&](auto& ids, std::string_view id) {
        if (!ids.contains(id)) {
            charge(sizeof(std::string_view) + 64);
            ids.insert(id);
        }
    };
    for (const auto& effect : effects) {
        step();
        if (!effect.original.target_id.starts_with("anchor:"))
            want(symbols, effect.original.target_id);
        if (!effect.original.alias_id.empty() && !names->aliases.contains(effect.original.alias_id)) {
            auto name = weak_external_name(model, effect.original.alias_id);
            charge(2 * sizeof(std::string) + 64 + effect.original.alias_id.size() + name.size());
            names->aliases.emplace(effect.original.alias_id, std::move(name));
        }
        if (effect.ordinary_choice)
            want(members, effect.ordinary_choice->target_member_id);
        if (effect.context == FoldSourceContext::Member)
            want(members, effect.source);
        if (effect.context == FoldSourceContext::Emission)
            want(emissions, effect.source);
    }
    if (!emissions.empty())
        for (const auto& emission : model.fold_emissions()) {
            step();
            if (emissions.contains(emission.id)) {
                charge(2 * sizeof(std::string) + 64 + emission.id.size() + emission.member_id.size());
                names->emission_members.emplace(emission.id, emission.member_id);
                want(members, emission.member_id);
            }
        }
    if (!symbols.empty())
        for (const auto& symbol : model.symbols()) {
            step();
            if (symbols.contains(symbol.id)) {
                charge(2 * sizeof(std::string) + 64 + symbol.id.size() + symbol.name.size());
                names->symbols.emplace(symbol.id, symbol.name);
            }
        }
    if (!members.empty())
        for (const auto& member : model.fold_members()) {
            step();
            if (members.contains(member.id)) {
                charge(2 * sizeof(std::string) + 64 + member.id.size() + member.name.size());
                names->members.emplace(member.id, member.name);
            }
        }
    detail::task_checkpoint(control);
    return names;
}
class WeakContextModel final : public QAbstractTableModel
{
  public:
    using QAbstractTableModel::QAbstractTableModel;
    void install(std::shared_ptr<const std::vector<diff::WeakDecisionEffect>> effects,
                 std::shared_ptr<const WeakContextNames> names)
    {
        beginResetModel();
        effects_ = std::move(effects);
        names_ = std::move(names);
        endResetModel();
    }
    const diff::WeakDecisionEffect* effect(int row) const
    {
        return effects_ && row >= 0 && static_cast<std::size_t>(row) < effects_->size()
                   ? &(*effects_)[static_cast<std::size_t>(row)]
                   : nullptr;
    }
    int rowCount(const QModelIndex& p = {}) const override
    {
        return p.isValid() || !effects_ ? 0 : static_cast<int>(effects_->size());
    }
    int columnCount(const QModelIndex& p = {}) const override { return p.isValid() ? 0 : 6; }
    QVariant headerData(int col, Qt::Orientation o, int role) const override
    {
        if (o != Qt::Horizontal || role != Qt::DisplayRole || col < 0 || col >= 6)
            return {};
        static constexpr const char* headers[]{"Relocation", "Context", "Source / object", "Before", "After", "Effect"};
        return headers[col];
    }
    QVariant data(const QModelIndex& i, int role) const override
    {
        const auto* e = effect(i.row());
        if (!i.isValid() || !e || i.column() < 0 || i.column() >= 6)
            return {};
        if (role == Qt::UserRole)
            return text(e->original.id);
        if (role != Qt::DisplayRole && role != Qt::ToolTipRole)
            return {};
        const QString values[]{text(e->original.id),
                               e->future_default                            ? "Member default (future)"
                               : e->context == FoldSourceContext::Canonical ? "Mapping field"
                               : e->active                                  ? "Occurrence"
                                                                            : "Occurrence (disabled)",
                               text(e->source.empty() ? e->unit : e->source),
                               expression(*e, false, names_.get()),
                               expression(*e, true, names_.get()),
                               e->effective_decision_changes ? "Decision changes" : "Unchanged override"};
        return role == Qt::DisplayRole ? bounded(values[i.column()])
                                       : "<pre>" + bounded(values[i.column()], 16384).toHtmlEscaped() + "</pre>";
    }

  private:
    std::shared_ptr<const std::vector<diff::WeakDecisionEffect>> effects_;
    std::shared_ptr<const WeakContextNames> names_;

  public:
    const WeakContextNames* names() const { return names_.get(); }
};
WeakContextView::WeakContextView(const QString& prefix, QWidget* parent) : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::flush_margins);
    auto* split = new QSplitter(Qt::Vertical, this);
    layout->addWidget(split);
    table_ = new QTableView(split);
    table_->setObjectName(prefix + "Effects");
    configure_result_table(*table_);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    model_ = new WeakContextModel(table_);
    table_->setModel(model_);
    static constexpr int widths[]{100, 175, 140, 230, 230, 140};
    for (int n = 0; n < 6; ++n)
        table_->setColumnWidth(n, widths[n]);
    details_ = new QPlainTextEdit(split);
    details_->setObjectName(prefix + "EffectDetails");
    details_->setReadOnly(true);
    split->setSizes({260, 180});
    connect(table_->selectionModel(), &QItemSelectionModel::currentChanged, this, [this] { details(); });
}
void WeakContextView::install(std::shared_ptr<const std::vector<diff::WeakDecisionEffect>> effects,
                              std::shared_ptr<const WeakContextNames> names)
{
    model_->install(std::move(effects), std::move(names));
    details_->clear();
    if (model_->rowCount())
        table_->setCurrentIndex(model_->index(0, 0));
}
void WeakContextView::details()
{
    const auto* e = model_->effect(table_->currentIndex().row());
    if (!e) {
        details_->clear();
        return;
    }
    QStringList lines{"Relocation: " + text(e->original.id),
                      "Object ID: " + text(e->unit),
                      "Context: " + scope(e->context),
                      "Context ID: " + text(e->source),
                      "Owner ID (unchanged): " + text(e->original.contribution_id),
                      e->future_default ? "Future member occurrences in this object."
                      : e->active       ? "Existing active occurrence."
                                        : "Existing disabled occurrence.",
                      "Before: " + expression(*e, false, model_->names()),
                      "After: " + expression(*e, true, model_->names()),
                      e->effective_decision_changes ? "The effective scoped decision changes."
                                                    : "The existing override is unchanged.",
                      "Relocation target ID (unchanged): " + text(e->original.target_id),
                      QString("Addend (unchanged): %1").arg(e->original.addend),
                      QString("Original field RVA: 0x%1").arg(e->original.source.value, 0, 16),
                      "Source (unchanged): " + text(e->original.provenance)};
    if (const auto* names = model_->names()) {
        lines << QString("Original field VA: 0x%1")
                     .arg(std::uint64_t(names->image_base) + e->original.source.value, 0, 16);
        if (const auto at = names->symbols.find(e->original.target_id); at != names->symbols.end())
            lines << "Raw relocation target name (unchanged): " + text(at->second);
        if (e->ordinary_choice)
            if (const auto at = names->members.find(e->ordinary_choice->target_member_id); at != names->members.end())
                lines << "Raw folded target name (unchanged): " + text(at->second);
        std::string_view member;
        if (e->context == FoldSourceContext::Member)
            member = e->source;
        else if (const auto at = names->emission_members.find(e->source); at != names->emission_members.end())
            member = at->second;
        if (const auto at = names->members.find(std::string(member)); at != names->members.end())
            lines << "Copied source raw name: " + text(at->second);
    }
    if (!e->original.file.empty())
        lines << "Saved in: " + text(e->original.file) + ":" + QString::number(e->original.line);
    if (e->original.observed_target)
        lines << QString("Observed relocation target RVA (unchanged): 0x%1").arg(e->original.observed_target->value, 0, 16);
    if (e->original.observed_absolute_value)
        lines << QString("Observed fixed ABS (unchanged): 0x%1").arg(*e->original.observed_absolute_value, 0, 16);
    if (e->ordinary_choice)
        lines << "Folded choice (unchanged): " + text(e->ordinary_choice->id) + " → " +
                     text(e->ordinary_choice->target_member_id)
              << "Folded choice source: " + text(e->ordinary_choice->provenance);
    lines << "Observations in the mapping and folded choices are unchanged. The final link is unresolved.";
    details_->setPlainText(lines.join('\n'));
}
} // namespace diffzilla::gui
