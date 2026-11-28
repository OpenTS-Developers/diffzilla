#include "linked_import_view.hpp"
#include "theme.hpp"
#include "diff_chrome.hpp"
#include "diff_pe_imports_json.hpp"
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QColor>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QSplitter>
#include <QStackedWidget>
#include <QTableWidget>
#include <QTreeWidget>
#include <QTreeWidgetItemIterator>
#include <QVBoxLayout>
#include <algorithm>
#include <array>
#include <map>
#include <set>
#include <variant>
namespace diffzilla::gui
{
namespace
{
using Json = nlohmann::json;
constexpr int KeyRole = Qt::UserRole, DetailRole = Qt::UserRole + 1, RvaRole = Qt::UserRole + 2;
constexpr int OrderSensitiveRole = Qt::UserRole;
QString text(const std::string& value) { return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size())); }
QString hex(const Json& value)
{
    return value.is_null() ? QString("unavailable") : "0x" + QString::number(value.get<std::uint64_t>(), 16);
}
QString number(const Json& value) { return value.is_null() ? QString("unknown") : text(value.dump()); }
QString verdict(const Json& value)
{
    return value.is_null() ? QString("unknown") : value.get<bool>() ? QString("same") : QString("different");
}
Json metadata(Json value)
{
    for (const auto* key : {"descriptors", "symbols", "words", "forwarders"})
        value.erase(key);
    return value;
}
using diff::import_output_detail::is_text;
constexpr std::size_t import_row_limit = 256;
const Json no_rows = Json::array();
using ImportKey = std::variant<std::string, std::uint16_t>;
std::optional<ImportKey> symbol_key(const Json& symbol)
{
    if (is_text(symbol.at("kind"), "name"))
        return symbol.at("name_bytes_hex").get<std::string>();
    if (is_text(symbol.at("kind"), "ordinal"))
        return symbol.at("ordinal").get<std::uint16_t>();
    return {};
}
std::optional<ImportKey> dll_key(const Json& descriptor)
{
    // The ASCII escape spelling is lossless and its escapes already use lower case.
    auto key = descriptor.at("library_bytes_escaped").get<std::string>();
    for (auto& c : key)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c + ('a' - 'A'));
    return key;
}
QString symbol_identity(const Json& symbol)
{
    if (is_text(symbol.at("kind"), "name"))
        return text(symbol.at("name_bytes_escaped"));
    if (is_text(symbol.at("kind"), "ordinal"))
        return "Ordinal " + number(symbol.at("ordinal"));
    return "Unknown import";
}
Json symbol_fingerprint(const Json& symbol)
{
    const auto& word = symbol.at("iat_value");
    return Json::array({symbol.at("kind"), symbol.at("name_bytes_hex"), symbol.at("ordinal"), symbol.at("hint"),
                        word == symbol.at("lookup_value") ? Json{} : word, symbol.at("bound_value"), symbol.at("unload_value")});
}
Json dll_fingerprint(const Json& descriptor)
{
    if (!descriptor.at("symbols_complete").get<bool>())
        return nullptr;
    std::vector<std::string> entries;
    for (const auto& symbol : descriptor.at("symbols")) {
        if (!symbol_key(symbol))
            return nullptr;
        entries.push_back(symbol_fingerprint(symbol).dump());
    }
    std::ranges::sort(entries);
    // Only repeated DLL identities use this fingerprint. Prefer the exact spelling
    // when multiple groups have the same contents, without splitting ordinary case-only pairs.
    return Json::array({entries, descriptor.at("library_bytes_hex"), descriptor.at("timestamp"),
                        descriptor.at("forwarder_chain"), descriptor.at("attributes")});
}
struct ImportPair {
    const Json* left = nullptr;
    const Json* right = nullptr;
    std::size_t left_index = 0, right_index = 0;
    bool moved = false, ambiguous = false;
};
// Repeated labels only match on visible content. Exact occurrences anchor the display
// before moves are considered. Both inputs are presentation prefixes (at most 256 rows).
template <class Key, class Fingerprint>
std::vector<ImportPair> pair_up(const Json& left, const Json& right, Key key, Fingerprint fingerprint, bool comparable_order)
{
    std::map<ImportKey, std::size_t> ids;
    const auto identify = [&](const Json& records) {
        std::vector<std::size_t> keys;
        for (const auto& record : records) {
            const auto value = key(record);
            keys.push_back(value ? ids.try_emplace(*value, ids.size() + 1).first->second : 0);
        }
        return keys;
    };
    const auto primary_a = identify(left), primary_b = identify(right);
    const auto counts = [](const auto& keys, std::size_t count) {
        std::vector<std::size_t> sizes(count + 1);
        for (auto id : keys)
            ++sizes[id];
        return sizes;
    };
    const auto total_a = counts(primary_a, ids.size()), total_b = counts(primary_b, ids.size());
    std::map<std::pair<std::size_t, std::string>, std::size_t> variants;
    const auto refine = [&](const Json& records, const auto& keys) {
        std::vector<std::size_t> refined;
        for (std::size_t i = 0; i < keys.size(); ++i) {
            const auto id = keys[i];
            const bool repeated = total_a[id] > 1 || total_b[id] > 1;
            const auto exact = id && repeated ? fingerprint(records[i]) : Json{};
            refined.push_back(!id || (repeated && exact.is_null()) ? 0
                : variants.try_emplace(std::pair{id, exact.dump()}, variants.size() + 1).first->second);
        }
        return refined;
    };
    const auto a = refine(left, primary_a), b = refine(right, primary_b);
    const auto variant_a = counts(a, variants.size()), variant_b = counts(b, variants.size());
    const auto width = b.size() + 1;
    std::vector<std::uint16_t> lengths((a.size() + 1) * width);
    const auto length = [&](std::size_t i, std::size_t j) -> auto& { return lengths[i * width + j]; };
    const auto equal = [&](std::size_t i, std::size_t j) { return a[i] && a[i] == b[j]; };
    for (auto i = a.size(); i-- > 0;)
        for (auto j = b.size(); j-- > 0;)
            length(i, j) = equal(i, j) ? length(i + 1, j + 1) + 1 : std::max(length(i + 1, j), length(i, j + 1));
    std::vector<std::size_t> mates(a.size(), b.size());
    std::vector<bool> anchors(a.size()), used(b.size());
    for (std::size_t i = 0, j = 0; i < a.size() && j < b.size();) {
        if (equal(i, j)) {
            anchors[i] = used[j] = true;
            mates[i++] = j++;
        } else if (length(i + 1, j) >= length(i, j + 1)) {
            ++i;
        } else {
            ++j;
        }
    }
    std::vector<std::size_t> remaining(variant_b.size(), b.size());
    for (std::size_t j = 0; j < b.size(); ++j)
        if (!used[j] && b[j] && variant_b[b[j]] == 1)
            remaining[b[j]] = j;
    for (std::size_t i = 0; i < a.size(); ++i)
        if (!anchors[i] && variant_a[a[i]] == 1 && remaining[a[i]] < b.size()) {
            const auto j = remaining[a[i]];
            used[j] = true;
            mates[i] = j;
        }
    std::vector<std::size_t> unpaired_a(total_a.size()), unpaired_b(total_b.size());
    for (std::size_t i = 0; i < a.size(); ++i)
        if (mates[i] == b.size())
            ++unpaired_a[primary_a[i]];
    for (std::size_t j = 0; j < b.size(); ++j)
        if (!used[j])
            ++unpaired_b[primary_b[j]];
    for (std::size_t id = 1; id < unpaired_a.size(); ++id)
        if (unpaired_a[id] && unpaired_b[id])
            comparable_order = false;
    std::vector<ImportPair> pairs;
    std::size_t j = 0;
    const auto insert_before = [&](std::size_t end) {
        for (; j < end; ++j)
            if (!used[j])
                pairs.push_back({nullptr, &right[j], 0, j, false, primary_b[j] && unpaired_a[primary_b[j]] != 0});
    };
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (anchors[i])
            insert_before(mates[i]);
        const bool paired = mates[i] < b.size();
        const bool ambiguous = paired ? variant_a[a[i]] > 1 || variant_b[a[i]] > 1 :
                                        primary_a[i] && unpaired_b[primary_a[i]] != 0;
        pairs.push_back({&left[i], paired ? &right[mates[i]] : nullptr, i, mates[i],
                         comparable_order && paired && !anchors[i], ambiguous});
    }
    insert_before(b.size());
    return pairs;
}
const Json* import_table(const Json& side, const char* kind)
{
    return is_text(side.at("state"), "captured") ? &side.at(kind) : nullptr;
}
enum class MissingImport { Absent, Unavailable, NotShown, UnknownIdentity, Ambiguous };
MissingImport missing_group(const Json* table)
{
    if (!table || !table->at("descriptor_count").is_number_unsigned())
        return MissingImport::Unavailable;
    // A display limit can truncate the symbols in the last group without omitting a group.
    return table->at("descriptor_count").get<std::size_t>() == table->at("descriptors").size()
               ? MissingImport::Absent : MissingImport::NotShown;
}
MissingImport missing_symbol(const Json* table, const Json* descriptor)
{
    if (!descriptor)
        return missing_group(table);
    if (!descriptor->at("symbols_complete").get<bool>())
        return MissingImport::NotShown;
    if (!table->at("identities_complete").get<bool>() &&
        std::ranges::any_of(descriptor->at("symbols"), [](const Json& symbol) { return is_text(symbol.at("kind"), "unknown"); }))
        return MissingImport::UnknownIdentity;
    return MissingImport::Absent;
}
QString missing_note(MissingImport reason, bool has_original, bool has_counterpart_group, bool duplicate)
{
    const auto opposite = has_original ? QString("linked exe") : QString("original");
    switch (reason) {
    case MissingImport::Absent:
        if (duplicate)
            return "Extra occurrence";
        if (has_counterpart_group)
            return "Not in this group in the " + opposite;
        return has_original ? "Only in the original" : "Only in the linked exe";
    case MissingImport::Unavailable:
        return "Import data unavailable in the " + opposite;
    case MissingImport::Ambiguous:
        return "No clear match among repeated imports";
    case MissingImport::NotShown:
        return "More imports not shown in the " + opposite;
    case MissingImport::UnknownIdentity:
        return "Some imports are unidentified in the " + opposite;
    }
    return {};
}
const Json& table_rows(const Json* group, const char* field)
{
    return group ? group->at(field) : no_rows;
}
template <class Key> std::set<ImportKey> visible_keys(const Json& records, Key key)
{
    std::set<ImportKey> keys;
    for (const auto& record : records)
        if (auto value = key(record))
            keys.insert(std::move(*value));
    return keys;
}
struct ImportOrderDisplay {
    bool raw_pairs_complete = false;
    std::array<std::set<std::uint32_t>, 2> slots_seen, moved_slots;
};
bool declared_words_reordered(const Json& document, const std::array<ImportOrderDisplay, 2>& display)
{
    const auto& target = document.at("target");
    const auto& base = document.at("base");
    if (!is_text(target.at("state"), "captured") || !is_text(base.at("state"), "captured"))
        return false;
    const auto& x = target.at("declared_iat");
    const auto& y = base.at("declared_iat");
    if (!x.at("rows_complete").get<bool>() || !y.at("rows_complete").get<bool>() ||
        x.at("directory") != y.at("directory") || x.at("words").size() != y.at("words").size() ||
        !std::ranges::all_of(display, &ImportOrderDisplay::raw_pairs_complete))
        return false;
    const auto moved = [&](std::size_t side, std::uint32_t rva) {
        // Normal and delay must not both claim the same slot.
        return (display[0].moved_slots[side].contains(rva) && !display[1].slots_seen[side].contains(rva)) ||
               (display[1].moved_slots[side].contains(rva) && !display[0].slots_seen[side].contains(rva));
    };
    bool differs = false;
    for (std::size_t n = 0; n < x.at("words").size(); ++n) {
        const auto& a = x.at("words")[n];
        const auto& b = y.at("words")[n];
        if (a.at("value").is_null() || b.at("value").is_null())
            return false;
        if (a.at("value") == b.at("value"))
            continue;
        const auto rva = a.at("rva").get<std::uint32_t>();
        if (!moved(0, rva) || !moved(1, rva))
            return false;
        differs = true;
    }
    return differs;
}
QTreeWidgetItem* fill_import_pairs(QTreeWidget& tree, const Json& document, const QStringList& expanded, bool keep,
                                  const QString& selected, bool& reordered, std::array<ImportOrderDisplay, 2>& display)
{
    QTreeWidgetItem* restore = nullptr;
    const auto& target = document.at("target");
    const auto& base = document.at("base");
    const auto image_bytes = is_text(target.at("state"), "captured") ? target.at("image_bytes").get<std::uint64_t>() : 0;
    using Tone = ui::TextTone;
    const auto paint = [](QTreeWidgetItem& item, std::initializer_list<int> columns, Tone tone) {
        if (tone != Tone::Default)
            for (const auto col : columns)
                item.setForeground(col, ui::tone_color(tone));
    };
    const auto add = [&](QTreeWidgetItem* parent, const QString& key, const QStringList& columns, const ImportPair& pair) {
        auto* item = parent ? new QTreeWidgetItem(parent, columns) : new QTreeWidgetItem(&tree, columns);
        item->setData(0, KeyRole, key);
        Json detail = Json::object();
        const auto plain = [](const Json& value) { return value.contains("symbols") ? metadata(value) : value; };
        if (pair.left)
            detail["original"] = plain(*pair.left);
        if (pair.right)
            detail["rebuilt"] = plain(*pair.right);
        item->setData(0, DetailRole, text(detail.dump(2)));
        for (int col = 0; col != columns.size(); ++col)
            item->setToolTip(col, "<qt>" + columns[col].toHtmlEscaped() + "</qt>");
        if (!selected.isEmpty() && key == selected)
            restore = item;
        return item;
    };
    std::size_t table_index = 0;
    for (const auto* kind : {"normal", "delay"}) {
        auto& evidence = display[table_index++];
        const QString prefix = std::string_view(kind) == "delay" ? "delay · " : "";
        const auto* original_table = import_table(target, kind);
        const auto* linked_table = import_table(base, kind);
        const auto& original_dlls = table_rows(original_table, "descriptors");
        const auto& linked_dlls = table_rows(linked_table, "descriptors");
        const auto original_catalog = missing_group(original_table), linked_catalog = missing_group(linked_table);
        const bool catalogs_complete = original_catalog == MissingImport::Absent && linked_catalog == MissingImport::Absent;
        const auto complete_raw = [](const Json* table) {
            return table && table->at("rows_complete").get<bool>() && table->at("identities_complete").get<bool>() &&
                   table->at("iat_slots_unique").get<bool>() && table->at("iat_values_complete").get<bool>();
        };
        evidence.raw_pairs_complete = catalogs_complete && complete_raw(original_table) && complete_raw(linked_table);
        const auto original_keys = visible_keys(original_dlls, dll_key), linked_keys = visible_keys(linked_dlls, dll_key);
        std::size_t index = 0;
        for (const auto& dll : pair_up(original_dlls, linked_dlls, dll_key, dll_fingerprint, catalogs_complete)) {
            reordered |= dll.moved;
            const auto key = QString("pair/%1/%2").arg(kind).arg(index++);
            const auto name = [&](const Json* descriptor) { return descriptor ? prefix + text(descriptor->at("library_bytes_escaped")) : QString{}; };
            const auto start = [](const Json* descriptor) { return descriptor ? hex(descriptor->at("iat_rva")) : QString{}; };
            bool start_differs = false;
            QStringList notes;
            auto dll_tone = Tone::Default;
            const bool group_confirmed = catalogs_complete && !dll.ambiguous;
            if (dll.left && dll.right) {
                start_differs = dll.left->at("iat_rva") != dll.right->at("iat_rva");
                if (start_differs)
                    notes.push_back("IAT start differs");
                if (dll.left->at("library_bytes_hex") != dll.right->at("library_bytes_hex"))
                    notes.push_back("DLL spelling differs");
                if (dll.left->at("timestamp") != dll.right->at("timestamp"))
                    notes.push_back("Timestamp differs");
                if (dll.left->at("forwarder_chain") != dll.right->at("forwarder_chain") ||
                    dll.left->at("attributes") != dll.right->at("attributes"))
                    notes.push_back("DLL settings differ");
                if (!notes.isEmpty()) {
                    dll_tone = group_confirmed ? Tone::Differs : Tone::Warning;
                    if (!group_confirmed) {
                        notes = QStringList{"DLL group match not verified"};
                        start_differs = false;
                    }
                }
            } else {
                const auto catalog = dll.left ? linked_catalog : original_catalog;
                const auto reason = dll.ambiguous && catalog == MissingImport::Absent ? MissingImport::Ambiguous : catalog;
                const auto& opposite_keys = dll.left ? linked_keys : original_keys;
                notes.push_back(missing_note(reason, dll.left != nullptr, false,
                                             opposite_keys.contains(*dll_key(*(dll.left ? dll.left : dll.right)))));
                dll_tone = reason == MissingImport::Absent ? Tone::Differs : Tone::Warning;
            }
            auto* item = add(nullptr, key, {name(dll.left), start(dll.left), name(dll.right), start(dll.right), {}}, dll);
            if (start_differs)
                paint(*item, {1, 3}, Tone::Differs);
            const auto& original_symbols = table_rows(dll.left, "symbols");
            const auto& linked_symbols = table_rows(dll.right, "symbols");
            const auto left_keys = visible_keys(original_symbols, symbol_key), right_keys = visible_keys(linked_symbols, symbol_key);
            const auto counterpart = [](const Json* table, const Json* descriptor, MissingImport catalog) {
                // An undisplayed descriptor may be another group for this DLL.
                return catalog == MissingImport::Absent ? missing_symbol(table, descriptor) : catalog;
            };
            const auto original_missing = counterpart(original_table, dll.left, original_catalog);
            const auto linked_missing = counterpart(linked_table, dll.right, linked_catalog);
            std::size_t changed = 0, uncertain = 0, row = 0;
            bool group_reordered = false;
            evidence.raw_pairs_complete &= dll.left && dll.right && group_confirmed;
            for (const auto& pair : pair_up(original_symbols, linked_symbols, symbol_key, symbol_fingerprint,
                                            group_confirmed && original_missing == MissingImport::Absent && linked_missing == MissingImport::Absent)) {
                group_reordered |= pair.moved;
                QStringList findings;
                auto tone = Tone::Default;
                auto slot_tone = Tone::Default;
                if (pair.left && pair.right) {
                    if (pair.left->at("hint") != pair.right->at("hint")) {
                        findings.push_back("Hint differs");
                        tone = Tone::Differs;
                    }
                    const auto& lv = pair.left->at("iat_value");
                    const auto& rv = pair.right->at("iat_value");
                    const auto lrva = pair.left->at("iat_rva").get<std::uint32_t>();
                    const auto rrva = pair.right->at("iat_rva").get<std::uint32_t>();
                    evidence.slots_seen[0].insert(lrva);
                    evidence.slots_seen[1].insert(rrva);
                    evidence.raw_pairs_complete &= lv.is_number() && rv.is_number() && lv == rv;
                    if (lrva != rrva && lv.is_number() && lv == rv) {
                        evidence.moved_slots[0].insert(lrva);
                        evidence.moved_slots[1].insert(rrva);
                    }
                    // If both slots just store their lookup word, a new pointer to the same name
                    // is a file layout change. A changed stored value on a matched row is separate.
                    if (lv.is_number() && rv.is_number() && lv != rv &&
                        (lv != pair.left->at("lookup_value") || rv != pair.right->at("lookup_value")))
                        findings.push_back("Stored slot value differs");
                    for (const auto& [field, label] : {std::pair{"bound_value", "Bound value differs"},
                                                       std::pair{"unload_value", "Unload value differs"}}) {
                        const auto& a = pair.left->at(field);
                        const auto& b = pair.right->at(field);
                        if (a != b)
                            findings.push_back(label);
                    }
                    if (!findings.isEmpty())
                        tone = Tone::Differs;
                } else {
                    evidence.raw_pairs_complete = false;
                    const auto identity = symbol_key(*(pair.left ? pair.left : pair.right));
                    if (!identity) {
                        findings.push_back("Identity unknown");
                        tone = Tone::Warning;
                    } else if (dll.left && dll.right) {
                        auto reason = pair.left ? linked_missing : original_missing;
                        if (pair.ambiguous && reason == MissingImport::Absent)
                            reason = MissingImport::Ambiguous;
                        findings.push_back(missing_note(reason, pair.left != nullptr, true,
                                                        (pair.left ? right_keys : left_keys).contains(*identity)));
                        tone = reason == MissingImport::Absent ? Tone::Differs : Tone::Warning;
                    }
                }
                const auto identity = [](const Json* symbol) { return symbol ? symbol_identity(*symbol) : QString{}; };
                const auto slot = [](const Json* symbol) { return symbol ? hex(symbol->at("iat_rva")) : QString{}; };
                const auto offset = [](const Json* descriptor, const Json* symbol) -> std::int64_t {
                    return symbol->at("iat_rva").get<std::int64_t>() - descriptor->at("iat_rva").get<std::int64_t>();
                };
                if (pair.left && pair.right) {
                    const auto left_offset = offset(dll.left, pair.left), right_offset = offset(dll.right, pair.right);
                    if (left_offset != right_offset) {
                        // PE32 slots are four bytes. A move or an insertion shifts positions without
                        // changing the spacing. Show the positions without marking every shift red.
                        const auto stride = [](std::size_t index) { return 4 * static_cast<std::int64_t>(index); };
                        if (left_offset - stride(pair.left_index) != right_offset - stride(pair.right_index)) {
                            findings.push_back("Relative slot differs");
                            slot_tone = tone = Tone::Differs;
                        } else if (pair.moved) {
                            slot_tone = Tone::Warning;
                        }
                    }
                }
                if (pair.left && pair.right && (!group_confirmed || pair.ambiguous) && !findings.isEmpty()) {
                    findings = QStringList{"Import match not verified"};
                    tone = Tone::Warning;
                    slot_tone = Tone::Default;
                }
                changed += tone == Tone::Differs;
                uncertain += tone == Tone::Warning;
                const auto note = findings.join("; ");
                auto* child = add(item, key + "/" + QString::number(row++),
                                  {identity(pair.left), slot(pair.left), identity(pair.right), slot(pair.right), note}, pair);
                paint(*child, {0, 2, 4}, tone);
                paint(*child, {1, 3}, slot_tone);
                for (const auto col : {1, 3}) {
                    const auto* symbol = col == 1 ? pair.left : pair.right;
                    const auto* descriptor = col == 1 ? dll.left : dll.right;
                    if (symbol)
                        child->setToolTip(col, QString("%1 (%2 bytes from start of this DLL's IAT)").arg(slot(symbol)).arg(offset(descriptor, symbol)));
                }
                if (pair.left)
                    if (const auto rva = pair.left->at("iat_rva").get<std::uint32_t>(); rva < image_bytes)
                        child->setData(0, RvaRole, rva);
            }
            if (changed)
                notes.push_back(QString("%1 import rows differ").arg(changed));
            if (uncertain)
                notes.push_back(QString("%1 import rows not verified").arg(uncertain));
            const auto note = notes.join("; ");
            item->setText(4, note);
            item->setToolTip(4, "<qt>" + note.toHtmlEscaped() + "</qt>");
            const auto group_tone = changed || dll_tone == Tone::Differs ? Tone::Differs
                                    : uncertain || dll_tone == Tone::Warning ? Tone::Warning : Tone::Default;
            paint(*item, {0, 2, 4}, group_tone);
            reordered |= group_reordered;
            item->setExpanded(keep ? expanded.contains(key) : !note.isEmpty() || group_reordered);
        }
    }
    return restore;
}
} // namespace
LinkedImportView::LinkedImportView(std::function<void(Rva)> navigate, QWidget* parent)
    : QWidget(parent), navigate_(std::move(navigate))
{
    setObjectName("linkedImportView");
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::flush_margins);
    layout->setSpacing(ui::no_spacing);
    status_ = new QLabel(this);
    status_->setObjectName("linkedDiffImportStatus");
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    status_->setContentsMargins(ui::cell_margins);
    layout->addWidget(status_);
    auto* bar = new QHBoxLayout;
    bar->setContentsMargins(ui::cell_margins);
    bar->setSpacing(ui::spacing_row);
    bar->addStretch();
    query_ = new QLineEdit(this);
    query_->setObjectName("linkedDiffImportFilter");
    query_->setPlaceholderText("Filter names, RVAs and values");
    query_->setToolTip("Also matches ordinals. The filter is case-sensitive.");
    query_->setFixedWidth(ui::filter_width);
    bar->addWidget(query_);
    all_records_ = new QCheckBox("All records", this);
    all_records_->setObjectName("linkedDiffImportAllRecords");
    all_records_->setToolTip("Each file's import records as read, with lookup words, hints, raw IAT words and bound imports, and every check.");
    bar->addWidget(all_records_);
    show_ = new QPushButton("Show original IAT slot", this);
    show_->setObjectName("linkedDiffImportShow");
    show_->setToolTip("Shows the original's slot for this row in Mapper while the results are current.");
    bar->addWidget(show_);
    layout->addLayout(bar);
    checks_ = new QLabel(this);
    checks_->setObjectName("linkedDiffImportChecks");
    checks_->setTextFormat(Qt::PlainText);
    checks_->setWordWrap(true);
    checks_->setContentsMargins(ui::cell_margins);
    layout->addWidget(checks_);
    split_ = new QSplitter(Qt::Vertical, this);
    views_ = new QStackedWidget(split_);
    pairs_ = new QTreeWidget(views_);
    pairs_->setObjectName("linkedDiffImportPairs");
    pairs_->setFrameShape(QFrame::NoFrame);
    pairs_->setColumnCount(5);
    pairs_->setMinimumHeight(ui::compact_text_height);
    pairs_->setHeaderLabels({"Original", "IAT RVA", "Linked exe", "IAT RVA", "Note"});
    pairs_->setSelectionMode(QAbstractItemView::SingleSelection);
    pairs_->setSelectionBehavior(QAbstractItemView::SelectRows);
    pairs_->header()->setStretchLastSection(true);
    const int pair_widths[]{300, 80, 300, 80};
    for (int n = 0; n != 4; ++n)
        pairs_->setColumnWidth(n, pair_widths[n]);
    views_->addWidget(pairs_);
    rows_ = new QTreeWidget(views_);
    views_->addWidget(rows_);
    rows_->setObjectName("linkedDiffImports");
    rows_->setFrameShape(QFrame::NoFrame);
    rows_->setColumnCount(9);
    rows_->setMinimumHeight(ui::compact_text_height);
    rows_->setHeaderLabels({"Side / DLL / import", "Index", "Lookup RVA", "IAT RVA", "Hint", "Lookup word", "IAT word",
                            "State / identity basis", "Timestamp"});
    rows_->setSelectionMode(QAbstractItemView::SingleSelection);
    rows_->setSelectionBehavior(QAbstractItemView::SelectRows);
    rows_->header()->setSectionsMovable(true);
    rows_->header()->setStretchLastSection(true);
    const int widths[]{340, 55, 95, 95, 55, 100, 100, 175, 105};
    for (int n = 0; n != 9; ++n)
        rows_->setColumnWidth(n, widths[n]);
    order_ = new QTableWidget(0, 3, split_);
    order_->setObjectName("linkedDiffImportOrder");
    configure_result_table(*order_);
    order_->setMinimumHeight(ui::compact_text_height);
    order_->setHorizontalHeaderLabels({"Independent comparison", "Normal / other", "Delay"});
    order_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    order_->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    details_ = new QPlainTextEdit(split_);
    details_->setObjectName("linkedDiffImportDetails");
    details_->setFrameShape(QFrame::NoFrame);
    details_->setReadOnly(true);
    details_->setMaximumBlockCount(4096);
    split_->setStretchFactor(0, 3);
    split_->setStretchFactor(1, 1);
    split_->setStretchFactor(2, 1);
    // Details stay collapsed until View > Details or a drag on the handle opens them.
    split_->setSizes({340, 240, 0});
    layout->addWidget(split_, 1);
    connect(query_, &QLineEdit::textChanged, this, [this] { filter(); });
    connect(rows_, &QTreeWidget::currentItemChanged, this, [this] { selection(); });
    connect(pairs_, &QTreeWidget::currentItemChanged, this, [this] { selection(); });
    connect(all_records_, &QCheckBox::toggled, this, [this](bool on) {
        views_->setCurrentWidget(on ? rows_ : pairs_);
        checks();
        selection();
    });
    connect(show_, &QPushButton::clicked, this, [this] {
        const auto* item = active()->currentItem();
        if (current_ && item && item->data(0, RvaRole).isValid() && navigate_)
            navigate_(Rva{item->data(0, RvaRole).toUInt()});
    });
    status();
    checks();
    selection();
}
QTreeWidget* LinkedImportView::active() const { return all_records_->isChecked() ? rows_ : pairs_; }
void LinkedImportView::set_current(bool value)
{
    current_ = value;
    status();
    selection();
}
void LinkedImportView::set_details_open(bool open)
{
    if (details_open_ == open)
        return;
    details_open_ = open;
    auto sizes = split_->sizes();
    sizes[2] = open ? 140 : 0;
    split_->setSizes(sizes);
}
void LinkedImportView::status()
{
    if (!captured_) {
        status_->setText("Waiting for the import table results.");
        return;
    }
    QStringList headline;
    if (!current_)
        headline.push_back("Out of date.");
    if (!summary_.isEmpty())
        headline.push_back(summary_);
    if (!complete_ && !summary_.isEmpty())
        headline.push_back("Some rows are not shown.");
    if (!problem_.isEmpty())
        headline.push_back(summary_.isEmpty() ? "Import results unavailable." : "Some import data is unavailable.");
    status_->setText(headline.join(' '));
    QStringList detail;
    if (!counts_.isEmpty())
        detail.push_back(counts_);
    if (!complete_ && !summary_.isEmpty())
        detail.push_back("The display is limited to 256 records and a 4 MiB budget per file. The file checks are not limited to displayed rows.");
    if (!problem_.isEmpty())
        detail.push_back(problem_);
    detail.push_back("Ordinals are numbers stored in the file, not names. An unknown import could not be identified from the file. IAT RVAs are slot addresses relative to the start of each executable image.");
    status_->setToolTip("<qt>" + detail.join("\n\n").toHtmlEscaped().replace('\n', "<br>") + "</qt>");
    set_warning_text(*status_, !current_ || !problem_.isEmpty() || !complete_);
}
void LinkedImportView::checks()
{
    const bool all = all_records_->isChecked();
    int failed = 0, separate = 0;
    QStringList grouped;
    bool grouped_differs = false;
    for (int row = 0; row != order_->rowCount(); ++row) {
        bool failing = false, independent = false;
        for (const int col : {1, 2}) {
            const auto& item = *order_->item(row, col);
            const auto verdict = item.text();
            if (verdict != "different" && verdict != "unknown")
                continue;
            failing = true;
            if (item.data(OrderSensitiveRole).toBool()) {
                grouped_differs |= verdict == "different";
                grouped.push_back(QString("%1 (%2): %3").arg(order_->item(row, 0)->text(), col == 1 ? "normal / other" : "delay", verdict));
            } else {
                independent = true;
            }
        }
        failed += failing;
        separate += independent;
        order_->setRowHidden(row, !all && !independent);
    }
    order_->setVisible(all || separate);
    checks_->setVisible(order_->rowCount() != 0);
    QStringList summary;
    if (!all && reordered_)
        summary.push_back("Import order differs among the matches shown.");
    if (all || grouped.isEmpty()) {
        if (failed)
            summary.push_back(QString("%1 of %2 import checks differ or are not known.").arg(failed).arg(order_->rowCount()));
        else if (!reordered_)
            summary.push_back(QString("All %1 positional import checks agree.").arg(order_->rowCount()));
    } else {
        summary.push_back(grouped_differs ? "Some order-sensitive file checks differ. See All records."
                                          : "Some order-sensitive file checks could not be verified. See All records.");
    }
    checks_->setText(summary.join(' '));
    checks_->setToolTip(!all && !grouped.isEmpty() ? "<qt>" + grouped.join('\n').toHtmlEscaped().replace('\n', "<br>") + "</qt>" : QString{});
    set_warning_text(*checks_, failed != 0 || reordered_);
}
void LinkedImportView::install(const diff::PeImportEvidence& input, std::string_view target, std::string_view base)
{
    const bool same = captured_ && target_ == target && base_ == base;
    const auto* old = same ? rows_->currentItem() : nullptr;
    const auto selected = old ? old->data(0, KeyRole).toString() : QString{};
    const auto* old_pair = same ? pairs_->currentItem() : nullptr;
    const auto pair_selected = old_pair ? old_pair->data(0, KeyRole).toString() : QString{};
    QStringList pairs_expanded;
    if (same)
        for (QTreeWidgetItemIterator it(pairs_); *it; ++it)
            if ((*it)->isExpanded())
                pairs_expanded.push_back((*it)->data(0, KeyRole).toString());
    const int vertical = rows_->verticalScrollBar()->value(), horizontal = rows_->horizontalScrollBar()->value();
    QStringList expanded;
    if (same)
        for (QTreeWidgetItemIterator it(rows_); *it; ++it)
            if ((*it)->isExpanded())
                expanded.push_back((*it)->data(0, KeyRole).toString());
    captured_ = true;
    target_ = target;
    base_ = base;
    problem_.clear();
    counts_.clear();
    summary_.clear();
    complete_ = true;
    reordered_ = false;
    const auto is_zero = [](const Json& value) { return value.is_number() && value.get<std::uint64_t>() == 0; };
    const auto dll_groups = [](const Json& value) {
        return number(value) + (value.is_number() && value.get<std::uint64_t>() == 1 ? " DLL group" : " DLL groups");
    };
    Json document;
    try {
        document = diff::pe_imports_json(input, target, base, import_row_limit);
    } catch (const ValidationError& error) {
        problem_ = text(diff::escaped_import_bytes(error.what())).left(4096);
        rows_->clear();
        pairs_->clear();
        order_->setRowCount(0);
        details_->clear();
        complete_ = false;
        status();
        checks();
        selection();
        return;
    }
    rows_->setUpdatesEnabled(false);
    rows_->clear();
    pairs_->clear();
    std::array<ImportOrderDisplay, 2> display;
    if (auto* pair = fill_import_pairs(*pairs_, document, pairs_expanded, same, pair_selected, reordered_, display))
        pairs_->setCurrentItem(pair);
    order_->setRowCount(0);
    QTreeWidgetItem* restore = nullptr;
    const auto add = [&](QTreeWidgetItem* parent, const QString& key, const QStringList& columns, const Json& detail,
                         std::optional<std::uint32_t> rva = {}) {
        auto* item = parent ? new QTreeWidgetItem(parent, columns) : new QTreeWidgetItem(rows_, columns);
        item->setData(0, KeyRole, key);
        item->setData(0, DetailRole, text(detail.dump(2)));
        if (rva)
            item->setData(0, RvaRole, *rva);
        for (int col = 0; col != columns.size(); ++col)
            item->setToolTip(col, "<qt>" + columns[col].toHtmlEscaped() + "</qt>");
        item->setExpanded(same ? expanded.contains(key) : parent == nullptr);
        if (!selected.isEmpty() && key == selected)
            restore = item;
        return item;
    };
    QStringList totals, summaries, problems;
    for (const auto* side : {"target", "base"}) {
        const bool original = std::string_view(side) == "target";
        const auto& value = document.at(side);
        const auto label = original ? QString("Original") : QString("Linked");
        const auto headline_label = original ? QString("Original") : QString("Linked exe");
        auto* group = add(nullptr, side, {label, {}, {}, {}, {}, {}, {}, text(value.at("state"))},
                          diff::import_output_detail::is_text(value.at("state"), "captured")
                              ? Json{{"sha256", value.at("sha256")},
                                     {"bound_directory", value.at("bound_directory")},
                                     {"bound_records_inspected", value.at("bound_records_inspected")}}
                              : value);
        if (!is_text(value.at("state"), "captured")) {
            summaries.push_back(headline_label + ": imports unavailable");
            problems.push_back(label + ": " + text(value.at("problem")));
            continue;
        }
        const auto& normal_count = value.at("normal").at("import_count");
        const auto& delay_count = value.at("delay").at("import_count");
        summaries.push_back(QString("%1: %2 normal, %3 delayed").arg(headline_label, number(normal_count), number(delay_count)));
        complete_ &= value.at("presentation").at("rows_complete").get<bool>();
        for (const auto* kind : {"normal", "delay"}) {
            const auto key = QString(side) + "/" + kind;
            const auto& table = value.at(kind);
            const auto title = QString(kind) + ": " + dll_groups(table.at("descriptor_count")) + ", " +
                               number(table.at("import_count")) + " entries";
            if (!is_zero(table.at("descriptor_count")) || !is_zero(table.at("import_count")))
                totals.push_back(label + " " + title);
            if (diff::import_output_detail::is_text(table.at("state"), "complete") &&
                !table.at("iat_values_complete").get<bool>())
                problems.push_back(label + " " + kind + ": some IAT file values are unavailable");
            auto* table_item =
                add(group, key, {title, {}, {}, {}, {}, {}, {}, text(table.at("state"))}, metadata(table));
            if (!table.at("problem").get<std::string>().empty())
                problems.push_back(label + " " + kind + ": " + text(table.at("problem")));
            for (const auto& descriptor : table.at("descriptors")) {
                const auto descriptor_key = key + "/" + number(descriptor.at("index"));
                auto* dll = add(table_item, descriptor_key,
                                {text(descriptor.at("library_bytes_escaped")),
                                 number(descriptor.at("index")),
                                 hex(descriptor.at("lookup_rva")),
                                 hex(descriptor.at("iat_rva")),
                                 {},
                                 {},
                                 {},
                                 text(descriptor.at("identity_basis")),
                                 hex(descriptor.at("timestamp"))},
                                metadata(descriptor));
                std::size_t index = 0;
                for (const auto& symbol : descriptor.at("symbols")) {
                    const auto identity = symbol_identity(symbol);
                    const auto rva = symbol.at("iat_rva").get<std::uint32_t>();
                    add(dll, descriptor_key + "/" + QString::number(index),
                        {identity, QString::number(index), hex(symbol.at("lookup_entry_rva")),
                         hex(symbol.at("iat_rva")),
                         diff::import_output_detail::is_text(symbol.at("kind"), "ordinal") ? QString("n/a")
                                                                                           : number(symbol.at("hint")),
                         hex(symbol.at("lookup_value")), hex(symbol.at("iat_value")),
                         text(symbol.at("identity_basis"))},
                        symbol,
                        original && rva < value.at("image_bytes").get<std::uint64_t>() ? std::optional(rva)
                                                                                       : std::nullopt);
                    ++index;
                }
            }
        }
        const auto& iat = value.at("declared_iat");
        auto* table = add(group, QString(side) + "/declared-iat",
                          {"Declared IAT words",
                           number(iat.at("slot_count")),
                           {},
                           hex(iat.at("directory").at("rva")),
                           {},
                           {},
                           {},
                           text(iat.at("state"))},
                          metadata(iat));
        if (!iat.at("problem").get<std::string>().empty())
            problems.push_back(label + " IAT: " + text(iat.at("problem")));
        for (const auto& word : iat.at("words")) {
            const auto rva = word.at("rva").get<std::uint32_t>();
            add(table, QString(side) + "/word/" + QString::number(rva),
                {"Raw DWORD", {}, {}, hex(word.at("rva")), {}, {}, hex(word.at("value")), "No inferred identity"}, word,
                original && rva < value.at("image_bytes").get<std::uint64_t>() ? std::optional(rva) : std::nullopt);
        }
        const auto& bound = value.at("bound");
        const auto bound_title = "Bound imports: " + dll_groups(bound.at("descriptor_count")) + ", " +
                                 number(bound.at("forwarder_count")) + " forwarders";
        if (!is_zero(bound.at("descriptor_count")) || !is_zero(bound.at("forwarder_count")))
            totals.push_back(label + " " + bound_title);
        auto* bound_item = add(group, QString(side) + "/bound",
                               {bound_title, {}, {}, {}, {}, {}, {}, text(bound.at("state"))}, metadata(bound));
        if (!bound.at("problem").get_ref<const Json::string_t&>().empty())
            problems.push_back(label + " bound: " + text(bound.at("problem")));
        for (const auto& descriptor : bound.at("descriptors")) {
            const auto key = QString(side) + "/bound/" + number(descriptor.at("index"));
            auto* dll = add(bound_item, key,
                            {text(descriptor.at("library_bytes_escaped")),
                             number(descriptor.at("index")),
                             {},
                             {},
                             {},
                             {},
                             {},
                             "Bound DLL metadata",
                             hex(descriptor.at("timestamp"))},
                            metadata(descriptor));
            for (const auto& forwarder : descriptor.at("forwarders"))
                add(dll, key + "/forwarder/" + number(forwarder.at("index")),
                    {text(forwarder.at("library_bytes_escaped")),
                     number(forwarder.at("index")),
                     {},
                     {},
                     {},
                     {},
                     {},
                     "Forwarder DLL metadata",
                     hex(forwarder.at("timestamp"))},
                    forwarder);
        }
    }
    // Keep the positional verdicts in All records. A failed order comparison can make
    // several of them fail, without proving whether those failures also have other causes.
    const auto add_order = [&](const QString& name, const Json& a, const Json& b, bool both,
                               bool original_order_sensitive = false, bool delay_order_sensitive = false) {
        const int row = order_->rowCount();
        order_->insertRow(row);
        const QStringList values{name, verdict(a), both ? verdict(b) : QString("n/a")};
        for (int col = 0; col != 3; ++col) {
            const auto tone = col && values[col] == "different" ? ui::TextTone::Differs
                              : col && values[col] == "unknown" ? ui::TextTone::Warning
                                                                : ui::TextTone::Default;
            auto* item = new ToneItem(values[col], tone);
            if ((col == 1 && original_order_sensitive) || (col == 2 && delay_order_sensitive))
                item->setData(OrderSensitiveRole, true);
            order_->setItem(row, col, item);
        }
    };
    const auto& order = document.at("order");
    const auto normal = [&](const char* field) { return order.is_null() ? Json{} : order.at("normal").at(field); };
    const auto delayed = [&](const char* field) { return order.is_null() ? Json{} : order.at("delay").at(field); };
    const auto global = [&](const char* field) { return order.is_null() ? Json{} : order.at(field); };
    const auto check_kind = [&](const char* name, const char* field, bool normal_sensitive, bool delay_sensitive) {
        add_order(name, normal(field), delayed(field), true, normal_sensitive, delay_sensitive);
    };
    constexpr auto dlls = "dll_order_equal", lookup = "lookup_import_order_equal", physical = "physical_iat_import_order_equal";
    check_kind("DLL grouping / descriptor order", dlls, true, true);
    check_kind("Lookup import order", lookup, true, true);
    check_kind("Hints in lookup order", "lookup_hint_sequence_equal", normal(lookup) != true, delayed(lookup) != true);
    check_kind("Physical IAT import order", physical, true, true);
    constexpr auto slot_rvas = "iat_slot_rvas_equal";
    check_kind("IAT slot RVAs", slot_rvas, false, false);
    check_kind("Raw IAT values", "iat_raw_values_equal",
               display[0].raw_pairs_complete && normal(physical) == false && normal(slot_rvas) == true,
               display[1].raw_pairs_complete && delayed(physical) == false && delayed(slot_rvas) == true);
    check_kind("Raw descriptor fields", "descriptor_fields_equal", normal(dlls) != true, delayed(dlls) != true);
    constexpr auto combined_order = "combined_physical_import_order_equal";
    add_order("Declared IAT geometry", global("declared_iat_geometry_equal"), {}, false);
    add_order("Declared IAT raw values", global("declared_iat_values_equal"), {}, false, declared_words_reordered(document, display));
    add_order("Normal + delay physical import order", global(combined_order), {}, false, true);
    for (const auto& [label, field] : {std::pair{"Bound DLL grouping / order", "dll_order_equal"},
                                       std::pair{"Bound forwarder DLL order", "forwarder_order_equal"},
                                       std::pair{"Bound timestamp sequence", "timestamp_sequence_equal"},
                                       std::pair{"Bound raw record fields", "record_fields_equal"}})
        add_order(label, order.is_null() ? Json{} : order.at("bound").at(field), {}, false);
    if (!document.at("order_problem").get<std::string>().empty())
        problems.push_back("Order: " + text(document.at("order_problem")));
    counts_ = totals.join(" · ");
    summary_ = summaries.join(" · ") + ".";
    problem_ = problems.join("\n");
    if (restore)
        rows_->setCurrentItem(restore);
    rows_->setUpdatesEnabled(true);
    filter();
    if (same) {
        rows_->verticalScrollBar()->setValue(vertical);
        rows_->horizontalScrollBar()->setValue(horizontal);
    }
    status();
    checks();
    selection();
}
void LinkedImportView::selection()
{
    const auto* item = active()->currentItem();
    const auto detail = item ? item->data(0, DetailRole).toString() : QString{};
    if (details_->toPlainText() != detail)
        details_->setPlainText(detail);
    show_->setEnabled(current_ && item && item->data(0, RvaRole).isValid() && bool(navigate_));
    show_->setToolTip(show_->isEnabled() ? QString("Shows the original's slot for this row in Mapper while the results are current.") : QString("Choose an import with an address in the original while this comparison is current."));
}
void LinkedImportView::filter()
{
    const auto query = query_->text();
    const auto match = [&](const auto& self, QTreeWidgetItem* item, bool parent_matches) -> bool {
        bool found = query.isEmpty() || parent_matches;
        for (int col = 0; col != item->columnCount(); ++col)
            found |= item->text(col).contains(query, Qt::CaseSensitive);
        bool child = false;
        for (int n = 0; n != item->childCount(); ++n)
            child |= self(self, item->child(n), found);
        item->setHidden(!found && !child);
        if (!query.isEmpty() && child)
            item->setExpanded(true);
        return found || child;
    };
    for (auto* tree : {rows_, pairs_})
        for (int n = 0; n != tree->topLevelItemCount(); ++n)
            match(match, tree->topLevelItem(n), false);
}
void LinkedImportView::copy_row()
{
    const auto* tree = active();
    const auto* item = tree->currentItem();
    if (!item)
        return;
    QStringList values;
    for (int visual = 0; visual != tree->columnCount(); ++visual)
        values.push_back(item->text(tree->header()->logicalIndex(visual)));
    QApplication::clipboard()->setText(values.join('\t'));
}
bool LinkedImportView::copy_if_focused()
{
    const auto* focus = QApplication::focusWidget();
    if (focus && (focus == active() || active()->isAncestorOf(focus))) {
        copy_row();
        return true;
    }
    if (focus && (focus == order_ || order_->isAncestorOf(focus))) {
        const int row = order_->currentRow();
        if (row >= 0) {
            QStringList values;
            for (int col = 0; col != order_->columnCount(); ++col)
                values.push_back(order_->item(row, col)->text());
            QApplication::clipboard()->setText(values.join('\t'));
        }
        return true;
    }
    if (focus && (focus == query_ || focus == details_ || details_->isAncestorOf(focus))) {
        if (focus == query_)
            query_->copy();
        else
            details_->copy();
        return true;
    }
    return false;
}
} // namespace diffzilla::gui
