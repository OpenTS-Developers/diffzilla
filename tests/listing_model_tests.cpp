#include "gui/listing_models.hpp"
#include "gui/theme.hpp"

#include <QAbstractItemModelTester>
#include <QApplication>
#include <QHeaderView>
#include <QFontDatabase>
#include <QFontMetrics>
#include <QImage>
#include <QItemSelectionModel>
#include <QPainter>
#include <QPaintEvent>
#include <QProxyStyle>
#include <QRegion>
#include <QTest>
#include <QStyleFactory>
#include <QStyle>
#include <QStyleOptionViewItem>
#include <QPersistentModelIndex>
#include <QSignalSpy>
#include <QTableView>

#include <algorithm>
#include <array>
#include <cmath>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include "test_case.hpp"

namespace {
using namespace diffzilla;
using namespace diffzilla::gui;
constexpr std::uint64_t rva_limit = std::uint64_t{1} << 32;

using ::diffzilla::test::require;

ViewPage sequence(std::uint32_t start, int count, std::uint32_t width = 1)
{
    ViewPage page;
    page.requested = Rva{start};
    if (start != 0) page.previous = Rva{start - 1};
    for (int i = 0; i < count; ++i) {
        ViewRow row;
        row.start = Rva{static_cast<std::uint32_t>(start + std::uint64_t{width} * i)};
        row.end = row.start.value + std::uint64_t{width};
        row.kind = ListingRowKind::Bytes; row.backing = ListingBacking::FileBytes;
        row.bytes = QStringLiteral("90"); row.text = QStringLiteral("db 0x90");
        row.module_ids = {"module-a"}; row.ownership = QStringLiteral("Module A");
        page.rows.push_back(std::move(row));
    }
    const auto end = start + std::uint64_t{width} * count;
    if (end < rva_limit) page.next = Rva{static_cast<std::uint32_t>(end)};
    return page;
}

void fill(ListingModel& model, std::uint32_t start, int count)
{
    require(count >= 1 && count <= ListingModel::max_rows, "invalid test fixture size");
    const int first = std::min(count, ListingModel::max_chunk_rows);
    model.set_page(sequence(start, first), 0x400000, QStringLiteral("module-a"));
    for (int done = first; done < count;) {
        const int size = std::min(count - done, ListingModel::max_chunk_rows);
        require(model.append_page(sequence(start + done, size)).accepted, "cannot create test window");
        done += size;
    }
}

void incremental_insertions()
{
    ListingModel model;
    QAbstractItemModelTester tester(&model, QAbstractItemModelTester::FailureReportingMode::Fatal);
    model.set_page(sequence(0x1000, 256), 0x400000, QStringLiteral("module-a"));
    QSignalSpy resets(&model, &QAbstractItemModel::modelReset);
    QSignalSpy insertions(&model, &QAbstractItemModel::rowsInserted);
    QSignalSpy removals(&model, &QAbstractItemModel::rowsRemoved);
    QPersistentModelIndex selected(model.index(17, 3));
    const auto source = selected.data(Qt::UserRole).toUInt();
    auto result = model.append_page(sequence(0x1100, 128));
    require(result.accepted && result.inserted == 128 && model.rowCount() == 384, "append did not insert adjacent rows");
    require(selected.row() == 17 && selected.data(Qt::UserRole).toUInt() == source, "append changed a persistent index");
    result = model.prepend_page(sequence(0x0f80, 128));
    require(result.accepted && result.inserted == 128 && model.rowCount() == 512, "prepend did not insert adjacent rows");
    require(selected.row() == 145 && selected.data(Qt::UserRole).toUInt() == source, "prepend failed to relocate a persistent index");
    require(model.first_address()->value == 0x0f80 && *model.end_address() == 0x1180, "merged boundaries are wrong");
    require(model.previous_address()->value == 0x0f7f && model.next_address()->value == 0x1180, "merged navigation cursors are wrong");
    require(resets.count() == 0 && insertions.count() == 2 && removals.count() == 0, "incremental insertion reset the model");
    require(model.requested().value == 0x1000, "merge changed the original direct navigation request");
    require(model.index(145, 3).data(Qt::DisplayRole).toString() == QStringLiteral("db 0x90"), "merge changed row presentation");
}

void rolling_cap_and_protection()
{
    ListingModel model;
    QAbstractItemModelTester tester(&model, QAbstractItemModelTester::FailureReportingMode::Fatal);
    fill(model, 0x1000, ListingModel::max_rows);
    QSignalSpy resets(&model, &QAbstractItemModel::modelReset);
    QSignalSpy removals(&model, &QAbstractItemModel::rowsRemoved);
    QPersistentModelIndex retained(model.index(2000, 0));
    QPersistentModelIndex evicted(model.index(5, 0));
    const std::array preserve{Rva{0x1000 + 1990}, Rva{0x1000 + 2047}};
    auto result = model.append_page(sequence(0x1800, 256), preserve);
    require(result.accepted && result.removed_front == 256 && result.removed_back == 0, "append trimmed the wrong edge");
    require(model.rowCount() == ListingModel::max_rows && model.first_address()->value == 0x1100, "append exceeded the rolling row cap");
    require(retained.isValid() && retained.row() == 1744 && retained.data(Qt::UserRole).toUInt() == 0x17d0, "trim lost a protected persistent row");
    require(!evicted.isValid(), "evicted row still has a valid persistent index");
    const std::array keep_front{Rva{0x1100}, Rva{0x1110}};
    result = model.prepend_page(sequence(0x1000, 256), keep_front);
    require(result.accepted && result.removed_back == 256 && result.removed_front == 0, "prepend trimmed the wrong edge");
    require(model.rowCount() == ListingModel::max_rows && *model.end_address() == 0x1800, "prepend exceeded the rolling row cap");
    require(retained.isValid() && retained.row() == 2000 && retained.data(Qt::UserRole).toUInt() == 0x17d0, "prepend changed retained identity");
    require(model.previous_address()->value == 0x0fff && model.next_address()->value == 0x1800, "trim did not reopen evicted boundaries");
    require(resets.count() == 0 && removals.count() == 2, "rolling trim reset the model");
    for (int i = 0; i < 12; ++i) {
        const auto end = static_cast<std::uint32_t>(*model.end_address());
        const std::array visible{model.row(model.rowCount() - 20)->start, model.row(model.rowCount() - 1)->start};
        require(model.append_page(sequence(end, 256), visible).accepted, "repeated scrolling stopped unexpectedly");
        require(model.rowCount() == ListingModel::max_rows, "repeated scrolling grew the row window");
    }
}

void protected_edge_and_partial_chunks()
{
    ListingModel model;
    fill(model, 0x4000, 1900);
    const std::array first{Rva{0x4000}};
    const auto result = model.append_page(sequence(0x4000 + 1900, 256), first);
    require(result.accepted && result.inserted == 148 && result.removed_front == 0 && result.removed_back == 0,
        "protected leading edge did not retain a bounded incoming subset");
    require(model.rowCount() == 2048 && *model.end_address() == 0x4800 && model.next_address()->value == 0x4800,
        "partial append cursor skipped omitted rows");
    const std::array endpoints{*model.first_address(), model.row(model.rowCount() - 1)->start};
    QSignalSpy inserted(&model, &QAbstractItemModel::rowsInserted);
    QSignalSpy removed(&model, &QAbstractItemModel::rowsRemoved);
    auto blocked = model.append_page(sequence(0x4800, 256), endpoints);
    require(!blocked.accepted && !blocked.problem.isEmpty(), "merge discarded protected rows");
    require(model.rowCount() == 2048 && inserted.count() == 0 && removed.count() == 0, "rejected merge changed model state");
    blocked = model.append_page(sequence(0x4800, 256), {}, ListingTrim::Back);
    require(!blocked.accepted, "merge accepted while discarding the entire incoming chunk");

    fill(model, 0x8000, 1900);
    const std::array last{model.row(model.rowCount() - 1)->start};
    const auto reverse = model.prepend_page(sequence(0x7f00, 256), last);
    require(reverse.accepted && reverse.inserted == 148 && model.first_address()->value == 0x8000 - 148,
        "protected trailing edge did not retain a bounded preceding subset");
    require(model.previous_address()->value == 0x8000 - 149 && *model.end_address() == 0x8000 + 1900,
        "partial prepend cursor skipped omitted rows");
}

void rejected_chunks()
{
    ListingModel model;
    model.set_page(sequence(0x1000, 4), 0, {});
    QPersistentModelIndex retained(model.index(0, 0));
    QSignalSpy resets(&model, &QAbstractItemModel::modelReset);
    QSignalSpy insertions(&model, &QAbstractItemModel::rowsInserted);
    QSignalSpy removals(&model, &QAbstractItemModel::rowsRemoved);
    auto reject = [&](ViewPage page, bool before = false) {
        const auto result = before ? model.prepend_page(std::move(page)) : model.append_page(std::move(page));
        require(!result.accepted && !result.problem.isEmpty(), "malformed or nonadjacent chunk was accepted");
        require(model.rowCount() == 4 && model.first_address()->value == 0x1000 && *model.end_address() == 0x1004,
            "rejected chunk changed the address range");
        require(retained.isValid() && retained.data(Qt::UserRole).toUInt() == 0x1000, "rejected chunk invalidated selection");
    };
    reject(sequence(0x1005, 3));
    reject(sequence(0x1003, 3));
    reject(sequence(0x0ffe, 1), true);
    reject(sequence(0x0ffe, 3), true);
    reject(sequence(0x1004, 257));
    reject({});
    auto pending = sequence(0x1004, 4); pending.pending = true; reject(pending);
    pending.rows.clear(); reject(pending);
    auto gap = sequence(0x1004, 3); gap.rows[1].start.value += 1; gap.rows[1].end += 1; reject(gap);
    auto overlap = sequence(0x1004, 3); overlap.rows[1].start.value -= 1; reject(overlap);
    auto empty_row = sequence(0x1004, 1); empty_row.rows[0].end = 0x1004; reject(empty_row);
    auto overflow = sequence(0x1004, 1); overflow.rows[0].end = rva_limit + 1; reject(overflow);
    const auto invalid_direction = model.append_page(sequence(0x1004, 1), {}, static_cast<ListingTrim>(123));
    require(!invalid_direction.accepted, "unknown trim direction was accepted");
    bool invalid_reset_rejected = false;
    try { model.set_page(gap, 0, {}); }
    catch (const std::invalid_argument&) { invalid_reset_rejected = true; }
    require(invalid_reset_rejected && model.rowCount() == 4, "invalid direct page was published");
    require(resets.count() == 0 && insertions.count() == 0 && removals.count() == 0, "rejected chunks emitted structural signals");
}

void address_ranges_and_bytes_position()
{
    QTableView view;
    ListingModel model(&view);
    view.setModel(&model);
    auto page = sequence(0x2000, 3, 0x100);
    page.rows[0].kind = ListingRowKind::Bss;
    page.rows[1].kind = ListingRowKind::Gap;
    page.rows[2].kind = ListingRowKind::Overlap;
    model.set_page(page, 0x400000, {});
    require(model.row_for_address(Rva{0x1fff}) == -1 && model.row_for_address(Rva{0x2000}) == 0
        && model.row_for_address(Rva{0x20ff}) == 0 && model.row_for_address(Rva{0x2100}) == 1
        && model.row_for_address(Rva{0x22ff}) == 2 && model.row_for_address(Rva{0x2300}) == -1,
        "address lookup confused collapsed storage or exclusive ends");
    require(model.append_page(sequence(0x2300, 1)).accepted, "explicit gap/conflict rows prevented a valid join");
    configure_listing_view(&view);
    require(view.horizontalHeader()->visualIndex(7) == 1 && !view.isColumnHidden(7), "bytes are not visible next to address");
    require(model.index(0, 7).data(Qt::DisplayRole).toString() == QStringLiteral("90"), "moving bytes changed their logical column");
    model.set_page(sequence(0xfffffff0, 1, 16), 0, {});
    require(*model.end_address() == rva_limit && !model.next_address(), "32-bit exclusive end overflowed");
    require(model.row_for_address(Rva{std::numeric_limits<std::uint32_t>::max()}) == 0, "terminal RVA lookup failed");
    model.set_page({}, 0, {});
    require(!model.first_address() && !model.end_address() && model.row_for_address(Rva{0}) == -1, "empty window has an address range");
    require(model.append_page(sequence(0, 1)).accepted, "empty initialized model cannot insert a first chunk");
}


ViewOwner owner(std::uint32_t start, std::uint64_t size, const char* id, const char* name)
{
    ViewOwner result;
    result.id = id; result.module_id = "module-a";
    result.name = QString::fromLatin1(name); result.raw_name = QStringLiteral("?raw_") + result.name;
    result.module = QStringLiteral("ExampleModule"); result.section = QStringLiteral(".data");
    result.start = Rva{start}; result.size = size; result.kind = SectionKind::Data;
    return result;
}

void contribution_groups()
{
    QTableView view;
    ListingModel model(&view); view.setModel(&model);
    QAbstractItemModelTester tester(&model, QAbstractItemModelTester::FailureReportingMode::Fatal);
    auto page = sequence(0x2000, 4, 4);
    const auto first = owner(0x2000, 8, "owner-a", "PointerTable");
    const auto second = owner(0x2008, 8, "owner-b", "OtherData");
    for (int i = 0; i < 4; ++i) {
        auto& row = page.rows[static_cast<std::size_t>(i)];
        row.owner_records = {i < 2 ? first : second}; row.owner_count = 1;
        row.text = QStringLiteral("dd 0x00401234"); row.relocation_field = true;
        row.bytes = QStringLiteral("34 12 40 00");
    }
    page.rows[1].symbols = {"interior-alias"};
    page.rows[1].anchors.push_back({"interior-alias", QStringLiteral("InteriorAlias"), {}, QStringLiteral("symbol"), Rva{0x2004}});
    model.set_page(page, 0x400000, {}); configure_listing_view(&view);
    require(model.rowCount() == 4 && model.row_for_address(Rva{0x2004}) == 1, "grouping inserted synthetic address rows");
    require(model.index(0, 0).data(listing_group_begin_role).toBool()
        && model.index(2, 0).data(listing_group_begin_role).toBool(), "contribution starts have no boundary role");
    require(model.index(1, 0).data(listing_heading_role).toString().isEmpty(), "interior alias created a contribution heading");
    require(model.index(1, 0).data(listing_group_end_role).toBool()
        && model.index(3, 0).data(listing_group_end_role).toBool(), "contribution ends have no boundary role");
    const auto heading = model.index(0, 0).data(listing_heading_role).toString();
    require(heading.contains("PointerTable") && heading.contains("ExampleModule") && heading.contains(".data")
        && heading.contains("0x8 bytes"), "contribution caption omits structured ownership or size");
    require(model.index(1, 3).data(listing_offset_role).toString() == QStringLiteral("+0x04"), "data slot has no contribution-relative offset");
    require(model.index(1, 3).data(Qt::DisplayRole).toString() == QStringLiteral("dd 0x00401234"), "data offset replaced the original encoded value");
    require(view.rowHeight(0) == view.rowHeight(1) + listing_heading_height(model.index(0, 0), view.fontMetrics()),
        "heading height does not equal one fixed band");
    model.set_raw_names(true);
    require(model.index(0, 0).data(listing_heading_role).toString().contains("?raw_PointerTable"), "raw toggle omitted contribution heading");
    require(model.index(1, 3).data(Qt::DisplayRole).toString() == QStringLiteral("dd 0x00401234"), "raw toggle replaced original data");

    auto code = page; code.rows.resize(1); code.rows[0].kind = ListingRowKind::Instruction;
    code.rows[0].owner_records[0].kind = SectionKind::Code; code.rows[0].text = QStringLiteral("mov eax, 0x00401234");
    model.set_page(code, 0x400000, {});
    require(model.index(0, 3).data(listing_offset_role).toString().isEmpty()
        && model.index(0, 3).data(Qt::DisplayRole).toString() == QStringLiteral("mov eax, 0x00401234"), "grouping rewrote an instruction operand");
    code.rows[0].owner_records.push_back(second); code.rows[0].owner_count = 2;
    code.rows[0].kind = ListingRowKind::Overlap; code.rows[0].conflict = true;
    model.set_page(code, 0x400000, {});
    require(model.index(0, 0).data(listing_heading_role).toString().contains("Conflict")
        && model.index(0, 3).data(listing_offset_role).toString().isEmpty(), "conflicting ownership was presented as one data allocation");
}

double luminance(const QColor& value)
{
    const auto channel = [](double value) { return value <= 0.04045 ? value / 12.92 : std::pow((value + 0.055) / 1.055, 2.4); };
    return channel(value.redF()) * 0.2126 + channel(value.greenF()) * 0.7152 + channel(value.blueF()) * 0.0722;
}

double contrast(const QColor& first, const QColor& second)
{
    const auto a = luminance(first), b = luminance(second);
    return (std::max(a, b) + 0.05) / (std::min(a, b) + 0.05);
}

void decoded_gap_rows_stay_unowned()
{
    QTableView view;
    ListingModel model(&view); view.setModel(&model);
    auto page = sequence(0x3000, 5, 2);
    page.rows[0].kind = ListingRowKind::Gap;
    for (std::size_t i = 1; i < page.rows.size(); ++i) {
        page.rows[i].kind = ListingRowKind::Instruction;
        page.rows[i].tentative = i < 4;
        page.rows[i].text = QStringLiteral("push ebp");
        page.rows[i].bytes = QStringLiteral("66 55");
        page.rows[i].module_ids.clear(); page.rows[i].ownership.clear();
    }
    model.set_page(page, 0x400000, {}); configure_listing_view(&view);
    require(model.index(1, 2).data(Qt::DisplayRole).toString() == QStringLiteral("Code preview"),
            "a decoded unassigned instruction is not labeled as a preview");
    require(model.index(0, 2).data(Qt::DisplayRole).toString() == QStringLiteral("Gap")
        && model.index(4, 2).data(Qt::DisplayRole).toString() == QStringLiteral("Code"),
            "preview presentation changed ordinary gap or code labels");
    require(listing_row_is_unassigned(*model.row(1)) && model.row(1)->kind == ListingRowKind::Instruction
        && model.row(1)->tentative && model.row(1)->owners.empty() && model.row(1)->owner_count == 0,
            "preview presentation rewrote native kind or ownership");
    const auto heading = model.index(1, 0).data(listing_heading_role).toString();
    require(heading.contains("Code preview (unassigned)") && heading.contains("no allocation owns these bytes"),
            "preview rows have no truthful heading of their own");
    require(model.index(2, 0).data(listing_heading_role).toString().isEmpty(),
            "every preview row started a new group");
    require(model.index(0, 0).data(listing_heading_role).toString().contains("No module owns these bytes"),
            "the surrounding gap lost its own heading");
    require(model.index(1, 2).data(Qt::ToolTipRole).toString().contains("Code preview (unassigned)")
        && model.index(1, 2).data(Qt::AccessibleTextRole).toString() == QStringLiteral("Code preview (unassigned)")
        && model.index(1, 3).data(Qt::AccessibleDescriptionRole).toString().contains("no allocation owns these bytes"),
            "preview ownership is absent from tooltip or accessible roles");
    require(!model.index(1, 3).data(Qt::ToolTipRole).toString().contains("Contribution span:"),
            "preview heading pretended to be a contribution");
    require(view.columnWidth(2) >= view.fontMetrics().horizontalAdvance(QStringLiteral("Code preview")) + 16,
            "preview label is clipped by the configured Kind column");
    require(view.selectionBehavior() == QAbstractItemView::SelectRows && !view.selectionModel()->hasSelection(),
            "preview presentation changed row-selection behavior or manufactured a selection");
    for (const auto& theme : ui::themes()) {
        ui::select_theme(theme.id);
        const auto preview_color = model.index(1, 2).data(Qt::ForegroundRole).value<QBrush>().color();
        const auto preview_background = model.index(1, 0).data(Qt::BackgroundRole).value<QBrush>().color();
        require(preview_color != model.index(0, 2).data(Qt::ForegroundRole).value<QBrush>().color()
            && preview_color != model.index(4, 2).data(Qt::ForegroundRole).value<QBrush>().color(),
            "preview text shares gap or normal-code colors");
        require(preview_background != model.index(0, 0).data(Qt::BackgroundRole).value<QBrush>().color()
            && preview_background != ui::colors().base.color(),
            "preview background shares gap or normal-code colors");
        require(contrast(preview_color, preview_background) >= 4.5, "preview text fails 4.5:1 contrast");
        const auto legend = listing_legend();
        require(legend.contains("Code preview (unassigned)") && legend.contains(preview_color.name())
            && !legend.contains("Code?"), "legend disagrees with preview presentation");
    }
    ui::select_theme({});
    require(model.index(1, 3).data(Qt::DisplayRole).toString() == page.rows[1].text
        && model.index(1, 7).data(Qt::DisplayRole).toString() == page.rows[1].bytes,
            "preview presentation replaced original instruction or byte text");
}

void tentative_owned_code_keeps_ownership()
{
    QTableView view;
    ListingModel model(&view); view.setModel(&model);
    auto page = sequence(0x5000, 2, 2);
    auto allocation = owner(0x5000, 4, "owned-code", "OwnedFunction");
    allocation.kind = SectionKind::Code; allocation.section = QStringLiteral(".text");
    for (auto& row : page.rows) {
        row.kind = ListingRowKind::Instruction; row.tentative = true;
        row.owners = {allocation.id}; row.owner_count = 1; row.owner_records = {allocation};
        row.text = QStringLiteral("mov eax, ebx"); row.bytes = QStringLiteral("89 d8");
    }
    model.set_page(page, 0x400000, {}); configure_listing_view(&view);
    require(!listing_row_is_unassigned(*model.row(0))
        && model.index(0, 2).data(Qt::DisplayRole).toString() == QStringLiteral("Not reached"),
            "owned tentative code was labeled as unassigned preview");
    require(model.index(0, 0).data(listing_heading_name_role).toString() == allocation.name
        && model.index(0, 0).data(listing_heading_context_role).toString().contains(".text")
        && model.index(1, 0).data(listing_heading_role).toString().isEmpty(),
            "owned tentative code lost its real allocation heading");
    require(!model.index(0, 0).data(listing_heading_role).toString().contains("no allocation")
        && !model.index(0, 2).data(Qt::ToolTipRole).toString().contains("unassigned")
        && model.index(0, 2).data(Qt::AccessibleDescriptionRole).toString().contains("OwnedFunction"),
            "owned tentative code makes an unassigned claim");
    require(view.columnWidth(2) >= view.fontMetrics().horizontalAdvance(QStringLiteral("Not reached")) + 16,
            "unverified label is clipped by the Kind column");
    model.set_raw_names(true);
    require(model.index(0, 0).data(listing_heading_name_role).toString() == allocation.raw_name
        && model.index(0, 3).data(Qt::DisplayRole).toString() == page.rows[0].text
        && model.index(0, 7).data(Qt::DisplayRole).toString() == page.rows[0].bytes,
            "unverified presentation rewrote source text or raw ownership names");

    auto incomplete = page; incomplete.rows.resize(1); incomplete.rows[0].owner_records.clear();
    model.set_page(incomplete, 0, {});
    require(!listing_row_is_unassigned(*model.row(0))
        && model.index(0, 2).data(Qt::DisplayRole).toString() == QStringLiteral("Not reached")
        && !model.index(0, 0).data(listing_heading_role).toString().contains("no allocation"),
            "omitted owner records were treated as unassigned");
    incomplete.rows[0].owner_count = 0;
    model.set_page(incomplete, 0, {});
    require(!listing_row_is_unassigned(*model.row(0)), "owner IDs were ignored by unassigned classifier");
    incomplete.rows[0].owners.clear(); incomplete.rows[0].owner_records = {allocation};
    model.set_page(incomplete, 0, {});
    require(!listing_row_is_unassigned(*model.row(0)), "structured owner records were ignored by unassigned classifier");
    incomplete.rows[0].owner_records.clear(); incomplete.rows[0].owner_count = 1;
    model.set_page(incomplete, 0, {});
    require(!listing_row_is_unassigned(*model.row(0)), "total owner count was ignored by unassigned classifier");
}

void padding_folds_and_function_starts_are_marked()
{
    QTableView view;
    ListingModel model(&view); view.setModel(&model);
    auto page = sequence(0x7000, 6, 1);
    auto allocation = owner(0x7000, 6, "owned-code", "Owner");
    allocation.kind = SectionKind::Code;
    for (auto& row : page.rows) {
        row.kind = ListingRowKind::Instruction; row.tentative = true; row.text = QStringLiteral("nop"); row.bytes = QStringLiteral("90");
        row.owners = {allocation.id}; row.owner_count = 1; row.owner_records = {allocation};
    }
    // A function inside the contribution, after its first row.
    auto& function = page.rows[4];
    function.tentative = false; function.text = QStringLiteral("push ebp"); function.bytes = QStringLiteral("55");
    CatalogEntry entry;
    entry.id = "inner"; entry.name = QStringLiteral("Inner"); entry.kind = QStringLiteral("function"); entry.rva = function.start; entry.function = true;
    function.symbols = {entry.id}; function.anchors = {entry};
    model.set_page(page, 0x400000, {}); configure_listing_view(&view);
    require(model.rowCount() == 3 && model.index(0, 2).data().toString() == QStringLiteral("Padding")
        && model.index(0, 3).data().toString() == QStringLiteral("nop \u00d7 4"),
            "a run of padding instructions did not fold into one row");
    require(model.row_for_address(Rva{0x7002}) == 0 && model.row_for_address(Rva{0x7004}) == 1 && model.row(0)->end == 0x7004,
            "folding moved an address");
    require(model.index(1, 0).data(listing_group_function_role).toBool()
        && model.index(1, 0).data(listing_heading_name_role).toString() == QStringLiteral("Inner"),
            "a function start inside a contribution has no heading");
    require(!model.index(2, 0).data(listing_group_function_role).toBool(), "a row that starts no function was marked as one");
}

void row_tooltips_stay_short()
{
    ListingModel model;
    auto page = sequence(0x8000, 1, 4);
    QStringList details;
    for (int n = 0; n < 40; ++n) details << QStringLiteral("Symbol: S%1").arg(n) << QStringLiteral("Symbol ID: id-%1").arg(n);
    page.rows[0].details = details.join(u'\n');
    model.set_page(page, 0x400000, {});
    const auto tip = model.index(0, 3).data(Qt::ToolTipRole).toString();
    require(tip.count(u'\n') < 10 && !tip.contains(QStringLiteral("Symbol ID")) && tip.contains(QStringLiteral("more lines")),
            "a row tooltip lists everything the row holds");
    require(model.index(0, 3).data(Qt::AccessibleDescriptionRole).toString().contains(QStringLiteral("Symbol ID: id-39")),
            "the accessible description lost the row's full details");
}

void tentative_fallback_and_conflict_precedence()
{
    QTableView view;
    ListingModel model(&view); view.setModel(&model);
    auto page = sequence(0x6000, 4, 2);
    page.rows[0].kind = ListingRowKind::Bytes; page.rows[0].tentative = true;
    page.rows[0].text = QStringLiteral("db 0x0f, 0xff"); page.rows[0].bytes = QStringLiteral("0f ff");
    page.rows[1].kind = ListingRowKind::Instruction; page.rows[1].tentative = true; page.rows[1].conflict = true;
    page.rows[2].kind = ListingRowKind::Overlap; page.rows[2].tentative = true;
    page.rows[3].kind = ListingRowKind::Instruction; page.rows[3].tentative = true; page.rows[3].owner_count = 2;
    model.set_page(page, 0, {}); configure_listing_view(&view);
    require(model.index(0, 2).data(Qt::DisplayRole).toString() == QStringLiteral("Data")
        && !model.index(0, 2).data(Qt::ToolTipRole).toString().contains("Code")
        && !model.index(0, 0).data(listing_heading_role).toString().contains("Code preview"),
            "invalid/raw decode fallback was labeled as code");
    require(model.index(0, 3).data(Qt::DisplayRole).toString() == page.rows[0].text
        && model.index(0, 7).data(Qt::DisplayRole).toString() == page.rows[0].bytes,
            "raw fallback presentation rewrote original bytes");
    for (int row = 1; row < 4; ++row) {
        require(model.index(row, 2).data(Qt::DisplayRole).toString() == QStringLiteral("Conflict")
            && model.index(row, 2).data(Qt::AccessibleTextRole).toString() == QStringLiteral("Conflict")
            && !model.index(row, 2).data(Qt::ToolTipRole).toString().contains("Code preview"),
                "tentative decode confidence overrode ownership conflict");
        require(model.index(row, 2).data(Qt::ForegroundRole) == model.index(1, 2).data(Qt::ForegroundRole)
            && model.index(row, 0).data(Qt::BackgroundRole) == model.index(1, 0).data(Qt::BackgroundRole),
                "conflicting tentative row lost conflict colors");
    }
    require(model.index(1, 0).data(listing_heading_role).toString().contains("Overlapping allocations")
        && !model.index(1, 0).data(listing_heading_role).toString().contains("no allocation"),
            "conflict heading was overridden by preview heading");
}

void reference_field_marks_carry_their_state()
{
    QTableView view;
    ListingModel model(&view); view.setModel(&model);
    auto page = sequence(0x4000, 1, 8);
    page.rows[0].kind = ListingRowKind::Instruction; page.rows[0].tentative = true;
    page.rows[0].bytes = QStringLiteral("e8 00 00 00 00 90 90 90");
    page.rows[0].fields = {{1, 4}, {5, 2}};
    page.rows[0].field_states = {ReferenceState::Unresolved, ReferenceState::Rejected};
    model.set_page(page, 0x400000, {}); configure_listing_view(&view);
    const auto fields = model.index(0, 7).data(listing_field_role).toList();
    require(fields.size() == 2, "the marks of a row did not reach the delegate");
    for (const auto& entry : fields) require(entry.toList().size() == 3, "a mark carries no saved state");
    require(fields[0].toList()[2].toInt() == static_cast<int>(ReferenceState::Unresolved)
            && fields[1].toList()[2].toInt() == static_cast<int>(ReferenceState::Rejected),
            "the marks lost the state of their references");
    page.rows[0].field_states.clear();
    model.set_page(page, 0x400000, {});
    const auto plain = model.index(0, 7).data(listing_field_role).toList();
    require(plain.size() == 2 && plain[0].toList()[2].toInt() == static_cast<int>(ReferenceState::Accepted),
            "a row without saved states lost its marks");
}

void group_geometry_across_merges()
{
    QTableView view;
    ListingModel model(&view); view.setModel(&model);
    const auto allocation = owner(0x3000, 0x20, "owner-a", "Table");
    auto page = sequence(0x3004, 2, 4);
    for (auto& row : page.rows) { row.owner_records = {allocation}; row.owner_count = 1; }
    model.set_page(page, 0, {}); configure_listing_view(&view);
    QPersistentModelIndex retained(model.index(0, 0));
    require(retained.data(listing_group_continuation_role).toBool() && !retained.data(listing_group_begin_role).toBool(),
        "interior seek pretended to be a contribution start");
    const int old_heading = listing_heading_height(retained, view.fontMetrics());
    require(old_heading > 0 && model.index(1, 0).data(listing_group_tail_role).toBool(), "window continuation markers are missing");
    auto preceding = sequence(0x3000, 1, 4); preceding.rows[0].owner_records = {allocation}; preceding.rows[0].owner_count = 1;
    require(model.prepend_page(preceding).accepted, "cannot prepend grouped rows");
    update_listing_row_geometry(&view);
    require(retained.isValid() && retained.row() == 1 && listing_heading_height(retained, view.fontMetrics()) == 0,
        "old row0 retained a duplicate continuation heading after prepend");
    require(view.rowHeight(0) == view.rowHeight(1) + old_heading, "geometry did not follow the moved contribution heading");
    require(model.index(0, 0).data(listing_group_begin_role).toBool(), "actual start was lost after prepend");

    const auto large = owner(0x4000, 0x2000, "owner-large", "LargeTable");
    auto chunk = sequence(0x4000, 256);
    for (auto& row : chunk.rows) { row.owner_records = {large}; row.owner_count = 1; }
    model.set_page(chunk, 0, {});
    for (unsigned block = 1; block < 9; ++block) {
        chunk = sequence(0x4000 + block * 256, 256);
        for (auto& row : chunk.rows) { row.owner_records = {large}; row.owner_count = 1; }
        require(model.append_page(chunk).accepted, "grouped rolling window could not advance");
    }
    update_listing_row_geometry(&view);
    require(model.rowCount() == ListingModel::max_rows && model.first_address()->value == 0x4100
        && model.index(0, 0).data(listing_group_continuation_role).toBool(), "trimmed window lost its contribution continuation heading");
}

class FocusRecordingStyle final : public QProxyStyle {
public:
    FocusRecordingStyle() : QProxyStyle(QStyleFactory::create(QStringLiteral("Fusion"))) {}
    mutable QStyle::State body_state;
    void drawControl(ControlElement element, const QStyleOption* option, QPainter* painter,
                     const QWidget* widget = nullptr) const override
    {
        if (element == QStyle::CE_ItemViewItem) body_state = option->state;
        QProxyStyle::drawControl(element, option, painter, widget);
    }
};

void row_focus_is_visual_and_respects_column_order()
{
    QTableView view; view.resize(900, 220);
    auto* style = new FocusRecordingStyle; style->setParent(&view); view.setStyle(style);
    ListingModel model(&view); view.setModel(&model);
    auto page = sequence(0x7000, 2, 4);
    for (auto& row : page.rows) {
        row.kind = ListingRowKind::Instruction; row.tentative = true;
        row.text = QStringLiteral("push ebp"); row.bytes = QStringLiteral("66 55 90 90");
        row.fields = {{0, 1}, {1, 1}, {2, 1}};
        row.field_states = {ReferenceState::Accepted, ReferenceState::Unresolved, ReferenceState::Rejected};
    }
    model.set_page(page, 0, {}); configure_listing_view(&view);
    view.setColumnHidden(0, true);
    view.show(); view.activateWindow(); view.setFocus(); QApplication::processEvents();
    view.selectionModel()->setCurrentIndex(model.index(0, 3), QItemSelectionModel::NoUpdate);
    const QPersistentModelIndex cursor(view.currentIndex());
    require(!view.selectionModel()->hasSelection(), "focus fixture unexpectedly selected a row");
    auto render = [&](int row, int column, bool selected = false) {
        QImage image(160, 70, QImage::Format_ARGB32_Premultiplied); image.fill(Qt::white);
        QStyleOptionViewItem option; option.initFrom(&view); option.widget = &view;
        option.rect = image.rect(); option.font = view.font(); option.fontMetrics = view.fontMetrics();
        option.state |= QStyle::State_HasFocus;
        if (selected) option.state |= QStyle::State_Selected;
        else option.state &= ~QStyle::State_Selected;
        const auto index = model.index(row, column);
        QPainter painter(&image); view.itemDelegateForIndex(index)->paint(&painter, option, index); painter.end();
        require(!(style->body_state & QStyle::State_HasFocus), "delegate retained the cell-only focus rectangle");
        require(bool(style->body_state & QStyle::State_Selected) == selected, "row cue manufactured a selected cell");
        return image;
    };
    auto check = [&](int column, bool left, bool right) {
        view.clearFocus(); QApplication::processEvents(); const auto plain = render(0, column);
        view.setFocus(); QApplication::processEvents();
        require(view.hasFocus(), "row-focus fixture did not acquire keyboard focus");
        const auto focused = render(0, column);
        const auto body = listing_body_rect(model.index(0, column), focused.rect(), view.fontMetrics());
        const int middle = body.center().y();
        require(focused.pixelColor(80, body.top() + 1) != plain.pixelColor(80, body.top() + 1)
            && focused.pixelColor(80, body.bottom() - 1) != plain.pixelColor(80, body.bottom() - 1),
                "current-row focus cue does not continue across cells");
        require((focused.pixelColor(0, middle) != plain.pixelColor(0, middle)) == left
            && (focused.pixelColor(159, middle) != plain.pixelColor(159, middle)) == right,
                "row-focus endpoints ignore reordered or hidden columns");
        for (int y = body.top() + 2; y < body.bottom() - 1; ++y) {
            for (int x = 2; x < focused.width() - 2; ++x)
                require(focused.pixelColor(x, y) == plain.pixelColor(x, y), "row focus changed body text or reference byte overlays");
        }
        for (int y = 0; y < body.top(); ++y) {
            for (int x = 0; x < focused.width(); ++x)
                require(focused.pixelColor(x, y) == plain.pixelColor(x, y), "row focus changed contribution heading painting");
        }
    };
    check(7, true, false); check(3, false, false); check(6, false, true);
    view.horizontalHeader()->moveSection(view.horizontalHeader()->visualIndex(6), 0);
    check(6, true, false); check(7, false, false); check(5, false, true);
    view.setLayoutDirection(Qt::RightToLeft); QApplication::processEvents();
    check(6, false, true); check(7, false, false); check(5, true, false);
    view.clearFocus(); QApplication::processEvents(); const auto other_plain = render(1, 3);
    view.setFocus(); QApplication::processEvents(); const auto other_focused = render(1, 3);
    require(other_plain == other_focused, "focus cue was drawn on a noncurrent row");
    render(0, 7, true); render(0, 3, true);
    require(view.currentIndex() == cursor && !view.selectionModel()->hasSelection()
        && model.index(0, 7).data(Qt::DisplayRole).toString() == page.rows[0].bytes,
            "painting changed the cursor, selection, or exact source bytes");
}

class ViewportPaintRecorder final : public QObject {
public:
    QRegion painted;
protected:
    bool eventFilter(QObject*, QEvent* event) override
    {
        if (event->type() == QEvent::Paint) painted |= static_cast<QPaintEvent*>(event)->region();
        return false;
    }
};

void current_row_changes_repaint_complete_rows()
{
    QTableView view; view.resize(900, 220);
    ListingModel model(&view); view.setModel(&model);
    model.set_page(sequence(0x8000, 3, 4), 0, {}); configure_listing_view(&view);
    view.setColumnHidden(0, true);
    view.show(); view.activateWindow(); view.setFocus(); QTest::qWait(20);
    auto* selection = view.selectionModel();
    selection->select(model.index(0, 3), QItemSelectionModel::Select | QItemSelectionModel::Rows);
    selection->setCurrentIndex(model.index(0, 3), QItemSelectionModel::NoUpdate);
    QTest::qWait(20);
    const auto selected = selection->selection();
    ViewportPaintRecorder recorder; view.viewport()->installEventFilter(&recorder);
    auto row_rect = [&](int row) {
        return QRect(0, view.rowViewportPosition(row), view.viewport()->width(), view.rowHeight(row))
            .intersected(view.viewport()->rect());
    };
    auto require_painted = [&](const QRect& rect, const char* message) {
        require(!rect.isEmpty() && QRegion(rect).subtracted(recorder.painted).isEmpty(), message);
    };
    QTest::keyClick(&view, Qt::Key_Down, Qt::ControlModifier); QTest::qWait(20);
    require(view.currentIndex().row() == 1 && selection->selection() == selected,
            "Ctrl+Down changed selected rows instead of just keyboard focus");
    require_painted(row_rect(0), "Ctrl+Down left the previous row focus cue outside its dirty region");
    require_painted(row_rect(1), "Ctrl+Down did not dirty the complete new current row");
    recorder.painted = {};
    QTest::keyClick(&view, Qt::Key_Up, Qt::ControlModifier); QTest::qWait(20);
    require(view.currentIndex().row() == 0 && selection->selection() == selected,
            "Ctrl+Up changed selected rows instead of just keyboard focus");
    require_painted(row_rect(1), "Ctrl+Up left the previous row focus cue outside its dirty region");
    require_painted(row_rect(0), "Ctrl+Up did not dirty the complete new current row");

    // A hidden current cell has no visualRect; row invalidation must not depend on it.
    view.setColumnHidden(3, true); QTest::qWait(20); recorder.painted = {};
    selection->setCurrentIndex(model.index(1, 3), QItemSelectionModel::NoUpdate); QTest::qWait(20);
    require_painted(row_rect(0), "hidden previous cell suppressed old-row repaint");
    require_painted(row_rect(1), "hidden current cell suppressed new-row repaint");
    recorder.painted = {};
    view.clearFocus(); QTest::qWait(20);
    require_painted(row_rect(1), "losing keyboard focus did not erase the full row cue");
    recorder.painted = {};
    view.setFocus(); QTest::qWait(20);
    require_painted(row_rect(1), "gaining keyboard focus did not repaint the full row cue");
    require(selection->selection() == selected && view.currentIndex() == model.index(1, 3),
            "focus repaint changed selection or the current address cell");
}

void byte_hit_testing_with_heading()
{
    QTableView view; view.resize(950, 240);
    ListingModel model(&view); view.setModel(&model);
    auto page = sequence(0x1000, 1, 10);
    auto allocation = owner(0x1000, 10, "code", "CodeAllocation"); allocation.kind = SectionKind::Code;
    page.rows[0].owner_records = {allocation}; page.rows[0].owner_count = 1;
    page.rows[0].kind = ListingRowKind::Instruction;
    page.rows[0].bytes = QStringLiteral("C7 80 11 22 33 44 AA BB CC DD");
    page.rows[0].fields = {{2, 4}, {6, 4}};
    model.set_page(page, 0x400000, {}); configure_listing_view(&view);
    auto font = QFontDatabase::systemFont(QFontDatabase::GeneralFont); font.setPointSizeF(14.5);
    view.setFont(font);
    view.setColumnWidth(7, view.fontMetrics().horizontalAdvance(page.rows[0].bytes) + 48);
    update_listing_row_geometry(&view);
    view.show(); QApplication::processEvents(); view.doItemsLayout();
    const auto index = model.index(0, 7);
    const auto row_rect = view.visualRect(index);
    const auto body = listing_body_rect(index, row_rect, view.fontMetrics());
    require(body.top() > row_rect.top(), "byte hit fixture has no heading band");
    QStyleOptionViewItem option; option.initFrom(&view); option.widget = &view; option.rect = body;
    option.font = view.font(); option.fontMetrics = view.fontMetrics();
    option.text = page.rows[0].bytes; option.features |= QStyleOptionViewItem::HasDisplay;
    const auto rect = view.style()->subElementRect(QStyle::SE_ItemViewItemText, &option, &view).adjusted(view.style()->pixelMetric(QStyle::PM_FocusFrameHMargin, &option, &view) + 1, 0, 0, 0);
    for (unsigned byte = 0; byte < 10; ++byte) {
        const int character = static_cast<int>(byte * 3);
        const int x = rect.left() + view.fontMetrics().horizontalAdvance(option.text.left(character))
            + view.fontMetrics().horizontalAdvance(option.text.mid(character, 1)) / 2;
        const QPoint point(x, body.center().y());
        const auto hit = listing_byte_offset_at(&view, index, point);
        if (hit != byte) throw std::runtime_error("Proportional byte hit: expected " + std::to_string(byte)
            + ", actual " + (hit ? std::to_string(*hit) : std::string("none"))
            + ", point " + std::to_string(point.x()) + "," + std::to_string(point.y())
            + ", text rect " + std::to_string(rect.left()) + "," + std::to_string(rect.top())
            + ", body " + std::to_string(body.top()) + ".." + std::to_string(body.bottom())
            + ", font " + view.font().toString().toStdString());
        require(!listing_byte_offset_at(&view, index, QPoint(x, row_rect.top() + 3)), "heading click was mistaken for a byte");
    }
    const int space_x = rect.left() + view.fontMetrics().horizontalAdvance(QStringLiteral("C7"))
        + view.fontMetrics().horizontalAdvance(QStringLiteral(" ")) / 2;
    require(!listing_byte_offset_at(&view, index, QPoint(space_x, body.center().y())), "byte separator was mistaken for a hex glyph");
    require(!listing_byte_offset_at(&view, model.index(0, 3), body.center()), "instruction column was byte-hit-tested");
    const QPoint outside(rect.left() + view.fontMetrics().horizontalAdvance(option.text) + 8, body.center().y());
    require(!listing_byte_offset_at(&view, index, outside), "blank byte-cell space selected an imaginary byte");

    view.setColumnWidth(7, view.fontMetrics().horizontalAdvance(QStringLiteral("C7 80\u2026")) + 20);
    view.doItemsLayout();
    const auto narrow_body = listing_body_rect(index, view.visualRect(index), view.fontMetrics());
    option.rect = narrow_body;
    const auto narrow_text = view.style()->subElementRect(QStyle::SE_ItemViewItemText, &option, &view).adjusted(view.style()->pixelMetric(QStyle::PM_FocusFrameHMargin, &option, &view) + 1, 0, 0, 0);
    const QPoint visible_byte(narrow_text.left() + view.fontMetrics().horizontalAdvance(QStringLiteral("C")) / 2,
        narrow_body.center().y());
    require(listing_byte_offset_at(&view, index, visible_byte) == 0, "byte clipping shifted the first visible byte");
    const QPoint marker(narrow_text.right() - view.fontMetrics().horizontalAdvance(QStringLiteral("\u2026")) / 2,
        narrow_body.center().y());
    require(narrow_body.contains(marker) && !listing_byte_offset_at(&view, index, marker), "ellipsis area selected a hidden byte");
    require(index.data(Qt::DisplayRole).toString() == page.rows[0].bytes
        && index.data(Qt::ToolTipRole).toString().contains(page.rows[0].bytes), "byte elision replaced the raw copy or tooltip value");
}

void catalog_percent_formatting_is_bounded_and_shared() {
    CatalogModel model; CatalogEntry entry; entry.id = "entry"; entry.name = "Entry";
    model.set_entries({entry}, 0);
    for (const auto [value, expected] : {std::pair{26.666666666666668, QString("26.67%")},
         {99.9995, QString("99.99%")}, {100.0000001, QString("100.00%")}, {-0.0000001, QString("0.00%")},
         {std::numeric_limits<double>::quiet_NaN(), QString("-")}}) {
        auto scores = std::make_shared<MatchScores>(); scores->insert("entry", {value, "exact"});
        model.set_scores(scores, false);
        require(model.index(0, catalog_match_column).data().toString() == expected, "Catalog percent must be bounded and use native formatting");
    }
}
} // namespace

int main(int argc, char** argv)
{
    QApplication application(argc, argv);
    return ::diffzilla::test::run(argc, argv, {
        {"catalog_percent_formatting_is_bounded_and_shared", catalog_percent_formatting_is_bounded_and_shared},
        {"incremental_insertions", incremental_insertions},
        {"rolling_cap_and_protection", rolling_cap_and_protection},
        {"protected_edge_and_partial_chunks", protected_edge_and_partial_chunks},
        {"rejected_chunks", rejected_chunks},
        {"address_ranges_and_bytes_position", address_ranges_and_bytes_position},
        {"contribution_groups", contribution_groups},
        {"group_geometry_across_merges", group_geometry_across_merges},
        {"byte_hit_testing_with_heading", byte_hit_testing_with_heading},
        {"row_focus_is_visual_and_respects_column_order", row_focus_is_visual_and_respects_column_order},
        {"current_row_changes_repaint_complete_rows", current_row_changes_repaint_complete_rows},
        {"decoded_gap_rows_stay_unowned", decoded_gap_rows_stay_unowned},
        {"tentative_owned_code_keeps_ownership", tentative_owned_code_keeps_ownership},
        {"padding_folds_and_function_starts_are_marked", padding_folds_and_function_starts_are_marked},
        {"row_tooltips_stay_short", row_tooltips_stay_short},
        {"tentative_fallback_and_conflict_precedence", tentative_fallback_and_conflict_precedence},
        {"reference_field_marks_carry_their_state", reference_field_marks_carry_their_state},
    });
}
