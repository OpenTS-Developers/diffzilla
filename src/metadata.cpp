#include "diffzilla/metadata.hpp"

#include <algorithm>
#include <charconv>

namespace diffzilla {
namespace {

std::uint64_t number(std::string_view text)
{
    int radix = 10;
    if (text.starts_with("0x") || text.starts_with("0X")) { text.remove_prefix(2); radix = 16; }
    std::uint64_t value = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value, radix);
    if (text.empty() || parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size())
        throw ValidationError("invalid unsigned numeric field");
    return value;
}

} // namespace

const MetadataSchema& metadata_schema(MetadataKind kind)
{
    static const MetadataSchema source{"sources", {"id", "label", "sha256", "records"}, "sources.csv"};
    static const MetadataSchema alias{"aliases", {"id", "symbol", "name", "source", "record"},
        "aliases/idrange-00000000-100000000.csv"};
    static const MetadataSchema evidence{"evidence", {"id", "kind", "entity", "source", "record", "detail"},
        "evidence/idrange-00000000-100000000.csv"};
    static const MetadataSchema range{"ranges", {"id", "module", "section", "start", "end", "locked", "source", "record"},
        "ranges/idrange-00000000-100000000.csv"};
    static const MetadataSchema claim{"claims", {"id", "section", "start", "end", "owner", "candidate_owner", "content", "reason", "replica_group", "replica_slot"},
        "claims/idrange-00000000-100000000.csv"};
    static const MetadataSchema group{"claim-groups", {"id", "label", "expected_copies", "former_group"},
        "claim-groups/idrange-00000000-100000000.csv"};
    static const MetadataSchema grade{"grades", {"id", "subject_kind", "subject", "axis", "grade", "basis", "asserted_owner", "asserted_name", "start", "end", "witness_kind", "witness_key"},
        "grades/idrange-00000000-100000000.csv"};
    static const MetadataSchema origin{"claim-origins", {"id", "symbol", "former_claim", "start", "end", "reason", "replica_group", "replica_slot"},
        "claim-origins/idrange-00000000-100000000.csv"};
    switch (kind) {
    case MetadataKind::Source: return source;
    case MetadataKind::Alias: return alias;
    case MetadataKind::Evidence: return evidence;
    case MetadataKind::Range: return range;
    case MetadataKind::Claim: return claim;
    case MetadataKind::ClaimGroup: return group;
    case MetadataKind::Grade: return grade;
    case MetadataKind::ClaimOrigin: return origin;
    }
    throw ValidationError("unknown metadata kind");
}

std::optional<MetadataKind> metadata_kind(std::string_view path)
{
    if (path == "sources.csv") return MetadataKind::Source;
    for (const auto kind : {MetadataKind::Alias, MetadataKind::Evidence, MetadataKind::Range,
                            MetadataKind::Claim, MetadataKind::ClaimGroup, MetadataKind::Grade, MetadataKind::ClaimOrigin}) {
        const auto& schema = metadata_schema(kind);
        if (path.starts_with(schema.family) && path.size() > schema.family.size()
            && path[schema.family.size()] == '/' && path.ends_with(".csv")) return kind;
    }
    return std::nullopt;
}

bool annotation_table(std::string_view path)
{
    return std::ranges::any_of(annotation_kinds, [&](MetadataKind kind) {
        const auto family = metadata_schema(kind).family;
        return path == family || (path.starts_with(family) && path.size() > family.size() && path[family.size()] == '/');
    });
}

void validate_metadata_text(std::string_view text)
{
    for (std::size_t index = 0; index < text.size();) {
        const auto first = static_cast<unsigned char>(text[index++]);
        if (first == 0 || first == '\r' || first == '\n')
            throw ValidationError("metadata contains NUL or an unsupported line break");
        if (first < 0x80) continue;
        unsigned count = 0;
        std::uint32_t value = 0, minimum = 0;
        if (first >= 0xc2 && first <= 0xdf) {
            count = 1; value = first & 0x1fu; minimum = 0x80;
        } else if (first >= 0xe0 && first <= 0xef) {
            count = 2; value = first & 0x0fu; minimum = 0x800;
        } else if (first >= 0xf0 && first <= 0xf4) {
            count = 3; value = first & 0x07u; minimum = 0x10000;
        } else throw ValidationError("metadata is not valid UTF-8");
        if (text.size() - index < count) throw ValidationError("truncated UTF-8 sequence");
        for (unsigned part = 0; part < count; ++part) {
            const auto next = static_cast<unsigned char>(text[index++]);
            if ((next & 0xc0u) != 0x80u) throw ValidationError("invalid UTF-8 continuation");
            value = (value << 6) | (next & 0x3fu);
        }
        if (value < minimum || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff) || value == 0xfeff)
            throw ValidationError("unsupported UTF-8 encoding");
    }
}

void validate_metadata_row(MetadataKind kind, const std::vector<std::string>& row)
{
    const auto& schema = metadata_schema(kind);
    if (row.size() != schema.header.size()) throw ValidationError("wrong CSV column count");
    (void)write_csv(schema.header, {row});
    switch (kind) {
    case MetadataKind::Source:
        if (row[2].size() != 64 || !std::ranges::all_of(row[2], [](unsigned char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        })) throw ValidationError("invalid source SHA-256");
        (void)number(row[3]);
        break;
    case MetadataKind::Alias: case MetadataKind::Evidence:
        (void)number(row[4]);
        break;
    case MetadataKind::Range:
        if (!row[3].empty()) (void)number(row[3]);
        if (!row[4].empty()) (void)number(row[4]);
        if (row[5] != "true" && row[5] != "false") throw ValidationError("boolean field must be true or false");
        (void)number(row[7]);
        break;
    case MetadataKind::Claim:
        (void)number(row[2]); (void)number(row[3]);
        break;
    case MetadataKind::ClaimGroup:
        (void)number(row[2]);
        break;
    case MetadataKind::Grade:
        if (!row[8].empty()) (void)number(row[8]);
        if (!row[9].empty()) (void)number(row[9]);
        break;
    case MetadataKind::ClaimOrigin:
        (void)number(row[3]); (void)number(row[4]);
        break;
    }
}

} // namespace diffzilla
