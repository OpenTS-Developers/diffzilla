#include "diff_replicated_facts.hpp"
#include "sha256.hpp"
#include "replicated_group_review.hpp"
#include <algorithm>
#include <array>
#include <fstream>
#include <map>
#include <set>
#include <system_error>
namespace diffzilla::diff
{
namespace
{
namespace fs = std::filesystem;
// Version 2 adds the alignment, allocation fields and symbol fields of each copy. A version 1 file still loads; the
// kinds it lacks are not compared.
constexpr std::string_view header = "diffzilla-replicated-facts-v2", header_v1 = "diffzilla-replicated-facts-v1";
constexpr std::array<std::pair<std::string_view, std::string_view>, 10> kinds{{{"member", "members"},
                                                                              {"place", "places"},
                                                                              {"size", "sizes"},
                                                                              {"bytes", "bytes"},
                                                                              {"allocation", "allocations"},
                                                                              {"alignment", "alignments"},
                                                                              {"allocation fields", "allocation fields"},
                                                                              {"symbol fields", "symbol fields"},
                                                                              {"role", "roles"},
                                                                              {"reference", "references"}}};
// Kinds that facts saved by version 1 do not have.
constexpr std::array<std::string_view, 3> added_kinds{"alignment", "allocation fields", "symbol fields"};
const char* section_kind_word(SectionKind kind)
{
    switch (kind) {
    case SectionKind::Code: return "code";
    case SectionKind::ReadOnlyData: return "read-only data";
    case SectionKind::Data: return "data";
    case SectionKind::Bss: return "bss";
    }
    return "unknown";
}
std::string hex(std::uint64_t value)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    do {
        out.insert(out.begin(), digits[value & 0xf]);
        value >>= 4;
    } while (value);
    return "0x" + out;
}
bool digest_name(std::string_view digest)
{
    return digest.size() == 64 &&
           std::ranges::all_of(digest, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}
fs::path file(const fs::path& root, std::string_view digest)
{
    return root / ".local" / "diffzilla" / "replicated" / (std::string(digest) + ".tsv");
}
std::string escape(std::string_view text)
{
    std::string out;
    for (const char c : text)
        out += c == '\\' ? std::string("\\\\") : c == '\t' ? std::string("\\t") : c == '\n' ? std::string("\\n")
                                                            : c == '\r' ? std::string("\\r") : std::string(1, c);
    return out;
}
std::string unescape(std::string_view text)
{
    std::string out;
    for (std::size_t n = 0; n < text.size(); ++n) {
        if (text[n] != '\\' || n + 1 == text.size()) {
            out += text[n];
            continue;
        }
        const char next = text[++n];
        out += next == 't' ? '\t' : next == 'n' ? '\n' : next == 'r' ? '\r' : next;
    }
    return out;
}
using Key = std::pair<std::string_view, std::string_view>;
std::map<Key, const ReplicatedReviewFact*> index(const std::vector<ReplicatedReviewFact>& facts)
{
    std::map<Key, const ReplicatedReviewFact*> out;
    for (const auto& f : facts)
        out.emplace(Key{f.kind, f.key}, &f);
    return out;
}
// The saved and current facts without the kinds the saved facts were written before, so an older file reports no
// change it could not have seen.
std::pair<std::map<Key, const ReplicatedReviewFact*>, std::map<Key, const ReplicatedReviewFact*>>
comparable(const std::vector<ReplicatedReviewFact>& saved, const std::vector<ReplicatedReviewFact>& current)
{
    auto before = index(saved), after = index(current);
    for (const auto kind : added_kinds)
        if (std::ranges::none_of(saved, [&](const auto& f) { return f.kind == kind; }))
            std::erase_if(after, [&](const auto& entry) { return entry.first.first == kind; });
    return {std::move(before), std::move(after)};
}
} // namespace

std::vector<ReplicatedReviewFact> replicated_review_facts(const ProjectReadView& model,
                                                          const ReplicatedPolicyReview& review)
{
    const auto& data = review.data_summary();
    const auto& lifecycle = review.lifecycle_summary();
    std::map<std::string_view, const ProjectSymbol*> symbols;
    for (const auto& s : model.symbols())
        symbols.emplace(s.id, &s);
    std::map<std::string_view, const Contribution*> owners;
    for (const auto& c : model.contributions())
        owners.emplace(c.id, &c);
    const auto name = [&](std::string_view symbol) {
        const auto at = symbols.find(symbol);
        return at == symbols.end() ? std::string(symbol) : at->second->name;
    };
    std::vector<ReplicatedReviewFact> out;
    const auto add = [&](std::string_view kind, std::string_view key, std::string value, std::string label) {
        out.push_back({std::string(kind), std::string(key), std::move(value), std::move(label)});
    };
    for (const auto& copy : data.copies) {
        const auto& c = copy.original;
        const auto label = name(c.symbol);
        add("member", c.id, "module " + c.module + (c.unit == c.module ? std::string() : ", unit " + c.unit), label);
        add("place", c.id, hex(c.start.value), label);
        add("size", c.id, copy.size ? std::to_string(*copy.size) : std::string("unknown"), label);
        add("bytes", c.id,
            !copy.payload_hex.empty()      ? copy.payload_hex
            : !copy.payload_sha256.empty() ? "sha256 " + copy.payload_sha256.substr(0, 16)
            : c.storage == SectionKind::Bss ? std::string("zero-filled")
                                            : std::string("not read"),
            label);
        std::string owner = c.owner;
        if (const auto at = owners.find(c.owner); at != owners.end())
            owner += " at " + hex(at->second->rva.value) + ", " + std::to_string(at->second->size) + " bytes";
        add("allocation", c.id, owner, label);
        // What generation 2 of the data digest frames of the allocation and the symbol beyond the facts above.
        if (const auto at = owners.find(c.owner); at != owners.end()) {
            const auto& r = *at->second;
            add("alignment", c.id, r.alignment ? std::to_string(*r.alignment) : std::string("none"), label);
            add("allocation fields", c.id,
                "module " + r.module_id + ", section " + r.section_id + ", " + section_kind_word(r.kind) +
                    (r.comdat ? ", COMDAT" : "") + ", source " + (r.provenance.empty() ? std::string("none") : r.provenance),
                label);
        } else
            add("alignment", c.id, "unknown", label);
        if (const auto at = symbols.find(c.symbol); at != symbols.end()) {
            const auto& s = *at->second;
            add("symbol fields", c.id,
                std::string(s.binding == SymbolBinding::Local ? "local" : "external") + " " +
                    (s.kind == SymbolKind::Function ? "function" : "data") +
                    (s.absolute_value ? ", value " + hex(*s.absolute_value) : std::string()) +
                    ", type " + (s.type_id.empty() ? std::string("none") : s.type_id) + ", catalog " +
                    (s.catalog_id.empty() ? std::string("none") : s.catalog_id) + ", source " +
                    (s.provenance.empty() ? std::string("none") : s.provenance),
                label);
        }
    }
    for (const auto& fact : lifecycle.roles) {
        const auto& r = fact.original;
        std::string value = std::string(replicated_role_name(r.role)) + " of " + r.copy;
        if (fact.node < lifecycle.nodes.size()) {
            const auto& node = lifecycle.nodes[fact.node];
            value += " at " + hex(node.start.value) + ", " + std::to_string(node.size) + " bytes" +
                     (node.payload_sha256.empty() ? std::string() : ", sha256 " + node.payload_sha256.substr(0, 16)) +
                     ", allocation " + node.owner;
        } else
            value += " at " + hex(r.start.value);
        if (!r.enabled)
            value += ", disabled";
        add("role", r.id, std::move(value), r.entity_kind == ReplicatedEntityKind::Symbol ? name(r.entity) : r.entity);
    }
    std::set<std::string_view> references;
    const auto target = [](const ProjectReference& r) {
        return r.target_id + (r.addend ? (r.addend > 0 ? "+" : "-") + std::to_string(r.addend > 0 ? r.addend : -r.addend)
                                       : std::string());
    };
    for (const auto& f : data.fields) {
        references.insert(f.original.id);
        add("reference", f.original.id,
            "at " + hex(f.original.source.value) + " to " + target(f.original) +
                (f.word ? ", word " + hex(*f.word) : std::string()),
            f.target_name.empty() ? f.original.target_id : f.target_name);
    }
    for (const auto& edge : lifecycle.edges)
        if (edge.original && !edge.source_nodes.empty() && references.insert(edge.original->id).second)
            add("reference", edge.original->id,
                "at " + hex(edge.source.value) + " to " + target(*edge.original) +
                    (edge.destination ? ", reaching " + hex(edge.destination->value) : std::string()),
                name(edge.original->target_id));
    std::ranges::sort(out, [](const auto& a, const auto& b) { return std::tie(a.kind, a.key) < std::tie(b.kind, b.key); });
    return out;
}

void save_replicated_review_facts(const fs::path& root, std::string_view digest,
                                  const std::vector<ReplicatedReviewFact>& facts)
{
    if (root.empty() || !digest_name(digest))
        return;
    std::error_code error;
    const auto target = file(root, digest);
    fs::create_directories(target.parent_path(), error);
    if (error)
        return;
    const auto temporary = target.parent_path() / (std::string(digest) + ".tmp");
    {
        std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
        if (!out)
            return;
        out << header << '\n';
        for (const auto& f : facts)
            out << escape(f.kind) << '\t' << escape(f.key) << '\t' << escape(f.value) << '\t' << escape(f.label)
                << '\n';
        if (!out.flush()) {
            out.close();
            fs::remove(temporary, error);
            return;
        }
    }
    fs::rename(temporary, target, error);
    if (error)
        fs::remove(temporary, error);
}

std::optional<std::vector<ReplicatedReviewFact>> load_replicated_review_facts(const fs::path& root,
                                                                            std::string_view digest)
{
    if (root.empty() || !digest_name(digest))
        return std::nullopt;
    std::ifstream in(file(root, digest), std::ios::binary);
    std::string line;
    if (!in || !std::getline(in, line) || (line != header && line != header_v1))
        return std::nullopt;
    std::vector<ReplicatedReviewFact> out;
    while (std::getline(in, line)) {
        std::array<std::string, 4> cells;
        std::size_t at = 0, cell = 0;
        for (; cell < 4; ++cell) {
            const auto tab = line.find('\t', at);
            cells[cell] = unescape(std::string_view(line).substr(at, tab == line.npos ? line.npos : tab - at));
            if (tab == line.npos)
                break;
            at = tab + 1;
        }
        if (cell != 3)
            return std::nullopt;
        out.push_back({std::move(cells[0]), std::move(cells[1]), std::move(cells[2]), std::move(cells[3])});
    }
    return out;
}

std::string replicated_review_facts_digest(const std::optional<std::vector<ReplicatedReviewFact>>& facts)
{
    if (!facts) return {};
    detail::Sha256 hash;
    for (const auto& fact : *facts)
        for (const auto* cell : {&fact.kind, &fact.key, &fact.value}) {
            hash.update(std::to_string(cell->size()) + ":");
            hash.update(*cell);
        }
    return hash.finish();
}

std::vector<std::string> replicated_fact_kinds_changed(const std::vector<ReplicatedReviewFact>& saved,
                                                       const std::vector<ReplicatedReviewFact>& current)
{
    const auto [before, after] = comparable(saved, current);
    std::set<std::string_view> changed;
    for (const auto& [key, fact] : before)
        if (const auto at = after.find(key); at == after.end() || at->second->value != fact->value)
            changed.insert(key.first);
    for (const auto& [key, fact] : after)
        if (!before.contains(key))
            changed.insert(key.first);
    std::vector<std::string> out;
    for (const auto& [kind, plural] : kinds)
        if (changed.contains(kind))
            out.emplace_back(plural);
    return out;
}

std::vector<std::string> replicated_fact_changes(const std::vector<ReplicatedReviewFact>& saved,
                                                 const std::vector<ReplicatedReviewFact>& current, std::size_t limit)
{
    const auto [before, after] = comparable(saved, current);
    std::set<Key> keys;
    for (const auto& [key, fact] : before)
        keys.insert(key);
    for (const auto& [key, fact] : after)
        keys.insert(key);
    std::vector<std::string> out;
    for (const auto& [kind, plural] : kinds) {
        std::size_t shown = 0, more = 0;
        for (const auto& key : keys) {
            if (key.first != kind)
                continue;
            const auto old = before.find(key);
            const auto now = after.find(key);
            const auto* was = old == before.end() ? nullptr : old->second;
            const auto* is = now == after.end() ? nullptr : now->second;
            if (was && is && was->value == is->value)
                continue;
            if (shown == limit) {
                ++more;
                continue;
            }
            ++shown;
            const auto& label = is ? is->label : was->label;
            auto line = std::string(kind) + " " + (label.empty() || label == key.second
                                                       ? std::string(key.second)
                                                       : label + " (" + std::string(key.second) + ")") + ": ";
            if (!was)
                line += kind == "member" ? "added, " + is->value : "was absent, now " + is->value;
            else if (!is)
                line += kind == "member" ? "removed, was " + was->value : "was " + was->value + ", now absent";
            else
                line += "was " + was->value + ", now " + is->value;
            out.push_back(std::move(line));
        }
        if (more)
            out.push_back("and " + std::to_string(more) + " more changes to " + std::string(plural));
    }
    return out;
}
} // namespace diffzilla::diff
