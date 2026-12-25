#include "diff_name_proposals_json.hpp"
#include "name_rename_decisions.hpp"
#include "name_mapping_guard.hpp"
#include "startup_name.hpp"
#include "static_users.hpp"
#include "diff_name_proposals.hpp"
#include "text_format.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/query.hpp"
#include "diffzilla/relocation_conversion.hpp"
#include "diffzilla/seed.hpp"
#include <algorithm>
#include <cwctype>
#include <sstream>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace diffzilla::diff {
std::filesystem::path name_review_object_path(const std::filesystem::path& inventory,
    const std::filesystem::path& project, std::string spelling)
{
    std::ranges::replace(spelling, '\\', '/');
    auto path = std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(spelling.data()),spelling.size()));
    std::error_code error;
    if (path.is_relative()) {
        const auto local = inventory / path;
        path = std::filesystem::exists(local, error) || !std::filesystem::exists(project / path, error)
            ? local : project / path;
    }
    auto canonical = std::filesystem::weakly_canonical(path, error);
    if (!error) path = canonical;
    path = std::filesystem::absolute(path).lexically_normal();
#ifdef _WIN32
    auto text = path.native();
    std::ranges::transform(text, text.begin(), [](wchar_t c) { return std::towlower(c); });
    path = text;
#endif
    return path;
}
std::string name_review_missing_note(std::string_view symbol, std::span<const std::string> objects)
{
    std::string note = "For " + std::string(symbol) + ", " + std::to_string(objects.size())
        + (objects.size() == 1 ? " object was not compared: " : " objects were not compared: ");
    const auto shown = std::min<std::size_t>(objects.size(), 8);
    for (std::size_t i = 0; i < shown; ++i) note += (i ? ", " : "") + objects[i];
    if (shown < objects.size()) note += " (and " + std::to_string(objects.size() - shown) + " more)";
    return note + ". A name they use may stop matching. Compare them in Image diff, or tick this name to apply it.";
}
namespace {
// A stored target can be a symbol and a distance to its end or further, such as the address right behind an allocation. The
// mapping then has no name there, unless your object uses the same symbol and distance.
bool behind_its_target(const Reference& stored, const Reference& field, std::uint64_t address) {
    return stored.addend > 0 && stored.nearest_start && stored.nearest_size && address >= *stored.nearest_start
        && address - *stored.nearest_start >= *stored.nearest_size
        && (stored.target_name != field.target_name || stored.addend != field.addend);
}
std::string quote(std::string_view value) {
    std::string out = "\"";
    for (const auto c : value) { if (c == '"') out += '"'; out += c; }
    return out + '"';
}
// What a ticked row says for itself.
std::string shown_by(const NameProposal& row) {
    if (row.action == NameProposal::Action::Size) return "Your object states this size, and the contents are the same";
    if (!row.second_name_of.empty()) return "Your object has it at the same place as " + row.second_name_of;
    if (row.source == NameProposal::Source::Code) return row.evidence.empty() ? "Found by its code" : row.evidence.front().instruction;
    if (row.evidence.empty() || !row.occurrences) return {};
    const auto& first = row.evidence.front().function;
    return row.occurrences == 1 ? "A relocation of " + first + ", which matches, leads here"
        : std::to_string(row.occurrences) + " relocations of matching functions lead here, one of them in " + first;
}
std::string context(const NameProposal& row) {
    return row.proposed+(row.objects.empty()?std::string{}:" in "+row.objects.front().path);
}
std::string hex(std::uint64_t value) { std::ostringstream out; out << "0x" << std::hex << value; return out.str(); }
NamesListFile selected_names_file(std::span<const NameProposal> rows, const PeImage& image,
                                  std::span<const std::size_t> selected) {
    // The synthetic source contains only the selected rows, in review order.
    std::vector<std::size_t> indices(selected.begin(), selected.end());
    std::ranges::sort(indices);
    indices.erase(std::ranges::unique(indices).begin(), indices.end());
    NamesListFile file;
    file.rows.reserve(indices.size());
    for (const auto index : indices) {
        if (index >= rows.size()) throw ValidationError("Choose rows from the current Apply names list.");
        const auto& row = rows[index];
        NamesListRow entry;
        entry.line = file.rows.size() + 1; entry.address = image.image_base() + row.rva;
        entry.ticked = true; entry.selectable = row.selectable;
        entry.reason = row.conflict;
        entry.objects = row.objects;
        entry.name = row.proposed; entry.kind = row.kind; entry.current = row.current_name;
        entry.binding = row.binding; entry.size = row.size; entry.second_name_of = row.second_name_of;
        file.rows.push_back(std::move(entry));
    }
    file.lines = file.rows.size();
    std::string content;
    for(const auto& row:file.rows)content+=std::to_string(row.address)+":"+std::to_string(row.name.size())+":"+row.name+(row.binding==SymbolBinding::Local?" local":"")
        +(row.size?" "+std::to_string(*row.size):std::string{})+(row.second_name_of.empty()?std::string{}:" of "+row.second_name_of)+"\n";
    file.sha256 = sha256(content);
    return file;
}
}

std::vector<NameProposal> name_proposals(const SymbolInput& original, const SymbolInput& yours,
                                        const Result& raw, const PeImage& image, CompareOptions options, std::string* withheld, std::size_t* work) {
    if(withheld)withheld->clear();
    if(work)*work+=original.references.size()+yours.references.size()+raw.rows.size();

    std::vector<NameProposal> out;
    // A proposal proves correspondence of instructions, not similarity of bytes or display names.
    if (original.storage != Storage::Code || yours.storage != Storage::Code || !raw.compared_to_end()
        || raw.name_operands.empty()) return out;
    auto proof_original = original, proof_yours = yours;
    std::unordered_map<std::uint32_t, std::size_t> originals, rebuilt;
    for (std::size_t i = 0; i < proof_original.references.size(); ++i) originals.emplace(proof_original.references[i].offset, i);
    for (std::size_t i = 0; i < proof_yours.references.size(); ++i) rebuilt.emplace(proof_yours.references[i].offset, i);
    for (const auto& operand : raw.name_operands) {
        if(work)++*work;

        const auto found = rebuilt.find(operand.base_offset);
        if (found == rebuilt.end()) continue;
        const auto& field = yours.references[found->second];
        // A library alias of the mapping resolves to its default: the original's name is the library's own.
        if (field.target_name.empty() || !field.link_alias_default.empty()) continue;
        const auto address = std::int64_t(operand.original_address) - field.addend;
        if (address < image.image_base() || address >= std::int64_t(image.image_base()) + image.image_size()) continue;
        const auto rva = static_cast<std::uint32_t>(address - image.image_base());
        const auto section = std::ranges::find_if(image.sections(), [&](const auto& s) {
            return rva >= s.rva && std::uint64_t(rva) < std::uint64_t(s.rva) + loaded_section_size(s);
        });
        if (section == image.sections().end()) continue;
        const auto prior = originals.find(operand.original_offset);
        auto expected_storage = (section->characteristics & 0x20000020u) ? Storage::Code
            : std::uint64_t(rva)-section->rva >= section->raw_size ? Storage::Bss
            : (section->characteristics & 0x80000000u) ? Storage::Data : Storage::ReadOnlyData;
        if(prior!=originals.end()) {
            const auto& stored=original.references[prior->second];
            if(stored.target_address==static_cast<std::uint64_t>(address) && stored.target_storage)
                expected_storage=*stored.target_storage;
        }
        if(field.target_storage && *field.target_storage!=expected_storage) {
            if(withheld)*withheld="Matching code for "+original.name+" could not prove the storage of "+field.target_name+". Open the original symbol, correct its storage and compare again.";
            return {};
        }
        const bool unnamed = prior==originals.end() || behind_its_target(original.references[prior->second], field, operand.original_address);
        Reference replacement = unnamed ? field : original.references[prior->second];
        replacement.offset = operand.original_offset; replacement.target_address = address;
        replacement.target_name=field.target_name;replacement.addend=field.addend;replacement.no_name=false;
        if(!replacement.target_storage)replacement.target_storage=expected_storage;
        replacement.state = ReferenceState::Accepted;
        replacement.native_target.clear();
        proof_yours.references[found->second].target_address = address;
        if (prior == originals.end()) proof_original.references.push_back(replacement);
        else proof_original.references[prior->second] = replacement;
        if (numbered_compiler_name(field.target_name) || field.coff_section_target) continue;
        if (prior != originals.end() && !original.references[prior->second].no_name
            && original.references[prior->second].target_name == field.target_name
            && original.references[prior->second].addend == field.addend) continue;
        NameProposal row;
        row.rva = rva; row.proposed = field.target_name;
        row.kind = (section->characteristics & 0x20000000u) ? SymbolKind::Function : SymbolKind::Data;
        row.occurrences = 1;
        row.at_start = field.addend == 0;
        row.binding = field.coff_target_own_static ? SymbolBinding::Local : SymbolBinding::External;
        if(prior!=originals.end() && !original.references[prior->second].native_target.empty())
            row.prior_targets.push_back({original.references[prior->second].native_target,static_cast<std::uint32_t>(operand.original_address-image.image_base())});
        std::string instruction;
        if (operand.row < raw.rows.size() && raw.rows[operand.row].target)
            for (const auto& token : raw.rows[operand.row].target->tokens) instruction += token.text;
        row.evidence.push_back({original.name, std::move(instruction), original.address + operand.original_offset, operand.row});
        out.push_back(std::move(row));
    }
    if (out.empty()) return out;
    options.target_masks.clear(); options.base_masks.clear(); options.mask_settings_resolved = true;
    options.criteria = {}; options.padding = PaddingPolicy::Report;

    if(work)*work+=proof_original.references.size()+proof_yours.references.size()+raw.rows.size();
    const auto proof = compare(proof_original, proof_yours, options);
    if (!proof.complete || proof.strict_percent != 100 || proof.code_only_percent != 100) {
        if(withheld)*withheld="Matching code for "+original.name+" still differs from the original with the names of your object, so no name is taken from it. Compare it to see the difference.";
        return {};
    }
    return out;
}

void withhold_names_that_are_no_text(std::vector<NameProposal>& rows, std::vector<std::string>& withheld) {
    const auto readable = [](const std::string& text) {
        if (std::ranges::none_of(text, [](unsigned char c) { return c >= 0x80; })) return true;
        try { validate_metadata_text(text); } catch (const ValidationError&) { return false; }
        return true;
    };
    const auto show = [&](std::string& text) { if (!readable(text)) text = detail::printable_name(text); };
    std::erase_if(rows, [&](const NameProposal& row) {
        if (readable(row.proposed) && readable(row.second_name_of)) return false;
        const auto& name = readable(row.proposed) ? row.second_name_of : row.proposed;
        withheld.push_back((row.objects.empty() ? std::string{} : row.objects.front().path + ": ") + detail::printable_name(name)
            + " has a name that is not UTF-8, so the mapping cannot have it. Rename it in your source and compare again.");
        return true;
    });
    for (auto& row : rows) {
        show(row.conflict);
        for (auto& evidence : row.evidence) { show(evidence.function); show(evidence.instruction); }
    }
    for (auto& text : withheld) show(text);
}
std::vector<NameProposal> merge_name_proposals(std::span<const std::vector<NameProposal>> groups, std::size_t* work) {
    std::vector<NameProposal> rows;
    std::unordered_map<std::string, std::size_t> positions;
    std::vector<std::unordered_set<std::string>> stamped, prior_targets;
    std::set<std::size_t> mixed;
    for (const auto& group : groups) for (const auto& row : group) {
        if (work) ++*work;
        // A definition adds to a symbol that the mapping has, so it does not compete with a name for the address.
        const bool definition = row.source == NameProposal::Source::Definition;
        const auto key = (definition ? "definition:" : "") + std::to_string(row.rva) + ':' + row.proposed;
        const auto [it, added] = positions.emplace(key, rows.size());
        if (added) {
            rows.push_back(row); rows.back().objects.clear(); stamped.emplace_back();prior_targets.emplace_back();
            for(const auto& target:row.prior_targets)prior_targets.back().insert(target.first+":"+std::to_string(target.second));
            for(const auto& object:row.objects)if(stamped.back().insert(object.path).second)rows.back().objects.push_back(object);
            continue;
        }
        auto& existing = rows[it->second]; existing.occurrences += row.occurrences;
        existing.at_start = existing.at_start || row.at_start;
        if (row.source == NameProposal::Source::Relocation) existing.source = row.source;
        if (definition) {
            if (existing.size != row.size) {
                existing.ticked = false; existing.size.reset();
                existing.conflict = "Your objects state different sizes for " + row.proposed + ".";
            } else if (row.ticked && !existing.ticked && (!row.size || existing.size)) { existing.ticked = true; existing.conflict.clear(); }
        } else if (existing.binding != row.binding) mixed.insert(it->second);
        for(const auto& target:row.prior_targets)if(prior_targets[it->second].insert(target.first+":"+std::to_string(target.second)).second)existing.prior_targets.push_back(target);
        for (const auto& evidence : row.evidence) if (existing.evidence.size() < 8) existing.evidence.push_back(evidence);
        for(const auto& object:row.objects)if(stamped[it->second].insert(object.path).second)existing.objects.push_back(object);
    }
    std::unordered_map<std::uint32_t, std::size_t> counts;
    for (const auto& row : rows) { counts[row.rva] += row.source != NameProposal::Source::Definition; if (work) ++*work; }
    for (const auto n : mixed) {
        auto& row = rows[n];
        row.action = NameProposal::Action::Conflict; row.ticked = false; row.binding = SymbolBinding::External;
        row.conflict = row.proposed + " is a static in one of your objects and external in another, and both lead to this address.";
    }
    for (auto& row : rows) if (row.source != NameProposal::Source::Definition && counts[row.rva] > 1) {
        row.action = NameProposal::Action::Conflict; row.ticked = false;
        row.conflict = context(row)+" competes with another name for this original address. Tick one name to apply.";
    }
    return rows;
}

NameProposalPlan plan_name_proposals(const ProjectReadView& view, const PeImage& image, std::vector<NameProposal> rows,
                                    NameMappingGuard guard, const Listing* listing,
                                    const detail::MappingRecordDigests* records) {
    NameProposalPlan out;
    out.mapping_digest = view.mapping_digest(); out.image_sha256 = image.sha256();
    if(guard==NameMappingGuard::Snapshot)out.mapping_guard=diffzilla::detail::names_mapping_guard(view,&out.work,records);
    const auto& project = view;
    const diffzilla::detail::NameRenameDecisions reviewed_names(view);
    // Plan all non-conflicting addresses together; same-address alternatives are checked individually below.
    struct Extent { std::uint32_t start; std::uint64_t end; const ProjectSymbol* symbol; };
    std::vector<Extent> extents;
    std::unordered_map<std::uint32_t, std::size_t> address_counts;
    std::unordered_map<std::uint32_t, const ProjectSymbol*> at;
    std::unordered_map<StableId,const ProjectSymbol*> by_id;
    std::unordered_map<StableId,const Contribution*> contributions;
    for(const auto& contribution:project.contributions()){contributions.emplace(contribution.id,&contribution);++out.work;}
    std::unordered_map<std::string_view, std::vector<const ProjectSymbol*>> named;
    for (const auto& symbol : project.symbols()) {
        by_id.emplace(symbol.id,&symbol);
        named[symbol.name].push_back(&symbol);
        if (symbol.rva) {
            at.emplace(symbol.rva->value, &symbol);++address_counts[symbol.rva->value];
            if(symbol.size)extents.push_back({symbol.extent_start().value,symbol.extent_end(),&symbol});
        }
        ++out.work;
    }
    std::ranges::sort(extents,{},&Extent::start);
    for(std::size_t i=1;i<extents.size();++i)if(extents[i-1].end>extents[i].end){extents[i].end=extents[i-1].end;extents[i].symbol=extents[i-1].symbol;}
    // Where something starts, in the mapping or in a ticked row. No size goes past the next of them.
    std::vector<std::uint32_t> starts;
    for (const auto& symbol : project.symbols()) if (symbol.rva) starts.push_back(symbol.extent_start().value);
    for (const auto& row : rows) if (row.ticked) starts.push_back(row.rva);
    std::ranges::sort(starts);
    const auto fits = [&](std::uint32_t rva, std::uint64_t size) {
        const auto next = std::ranges::upper_bound(starts, rva);
        const auto section = std::ranges::find_if(image.sections(), [&](const auto& s) {
            return rva >= s.rva && rva + size <= std::uint64_t(s.rva) + loaded_section_size(s);
        });
        return section != image.sections().end() && (next == starts.end() || *next >= rva + size);
    };
    std::unordered_set<std::uint32_t> destinations;
    for (const auto& row : rows) destinations.insert(row.rva);
    // The modules whose relocations lead to an address that would get a static. The names list refuses some of them.
    std::unordered_map<std::uint32_t, std::set<std::string_view>> users;
    for (const auto& row : rows) if (row.ticked && row.binding == SymbolBinding::Local) users[row.rva];
    std::unordered_map<std::uint32_t, std::vector<StableId>> rebinds;
    std::optional<Listing> owned_listing;
    if (!listing) listing = &owned_listing.emplace(project, &image);
    for (const auto& reference : project.references()) {
        ++out.work;
        if (reference.state != diffzilla::ReferenceState::Accepted) continue;
        const auto info = listing->reference(reference.id);
        if (info) {
            const auto destination=info->intended_target?info->intended_target
                :!info->absolute_anchor && !reference.observed_absolute_value?reference.observed_target:std::nullopt;
            if (destination && destinations.contains(destination->value))
                rebinds[destination->value].push_back(reference.id);
            if (users.empty()) continue;
            const auto owner = contributions.find(reference.contribution_id);
            if (owner == contributions.end()) continue;
            const auto destination_used = info->intended_target ? info->intended_target : reference.observed_target;
            if (destination_used) if (const auto found = users.find(destination_used->value); found != users.end()) found->second.insert(owner->second->module_id);
            // A relocation can lead to a part of the symbol that the mapping has there.
            if (const auto target = by_id.find(reference.target_id); target != by_id.end() && target->second->rva)
                if (const auto found = users.find(target->second->rva->value); found != users.end()) found->second.insert(owner->second->module_id);
        }
    }
    std::unordered_map<std::uint32_t, std::shared_ptr<const std::vector<StableId>>> shared_rebinds;
    for(auto& [rva, references]:rebinds)shared_rebinds.emplace(rva,std::make_shared<const std::vector<StableId>>(std::move(references)));
    for (auto& row : rows) {
        ++out.work;
        const auto current = at.find(row.rva);
        if (current != at.end()) { row.current = current->second->id; row.current_name = current->second->name; }
        const bool second = !row.second_name_of.empty(), sizes = row.action == NameProposal::Action::Size || (row.source == NameProposal::Source::Definition && !second);
        if (sizes || second || address_counts[row.rva] > 1) {
            const auto here = named.find(row.proposed);
            const ProjectSymbol* same = nullptr;
            if (here != named.end()) for (const auto* symbol : here->second) if (symbol->rva && symbol->rva->value == row.rva) same = symbol;
            if (sizes) {
                if (!same || same->size) continue;
                row.current = same->id; row.current_name = same->name; row.action = NameProposal::Action::Size;
                if (row.ticked && !fits(row.rva, *row.size)) {
                    row.ticked = row.selectable = false;
                    row.conflict = "The size of " + context(row) + " would cover another symbol of the mapping, or end outside its section. Review the names after it.";
                }
                out.rows.push_back(std::move(row));
                continue;
            }
            if (same) continue; // The mapping has this name here already.
        }
        if (!second && row.current_name == row.proposed) continue;
        if (row.size && !fits(row.rva, *row.size)) row.size.reset();
        if (second) {
            const auto first = named.find(row.second_name_of);
            row.current.reset(); row.current_name.clear();
            if (first != named.end()) for (const auto* symbol : first->second) if (symbol->rva && symbol->rva->value == row.rva) {
                row.current = symbol->id; row.current_name = symbol->name;
                const auto owner = contributions.find(symbol->contribution_id);
                if (owner != contributions.end() && owner->second->comdat) {
                    row.ticked = row.selectable = false; row.action = NameProposal::Action::Conflict;
                    row.conflict = symbol->name + " is in a COMDAT allocation, which can have only one external name. Turn off COMDAT on the allocation to add " + row.proposed + ".";
                }
            }
        }
        const auto used = named.find(row.proposed);
        // Every object can have a static initializer.
        const bool another = row.binding == SymbolBinding::Local && diffzilla::detail::static_initializer_name(row.proposed)
            && used != named.end() && std::ranges::all_of(used->second, [](const auto* symbol) { return symbol->binding == SymbolBinding::Local; });
        if (used != named.end() && !another) {
            row.action = NameProposal::Action::Conflict; row.ticked = false; row.selectable = false;
            row.conflict = "The mapping already uses "+context(row)+" at another address. Open Pair with for the rebuilt symbol and choose its original symbol.";
        } else if (second) {
            if (row.action != NameProposal::Action::Conflict) row.action = NameProposal::Action::SecondName;
        } else if (row.action != NameProposal::Action::Conflict) row.action = row.current ? NameProposal::Action::Rename : NameProposal::Action::Name;
        if (row.ticked && row.binding == SymbolBinding::Local)
            if (const auto reason = diffzilla::detail::static_refusal(row.proposed, users[row.rva], view.modules(), row.objects); !reason.empty()) {
                row.action = NameProposal::Action::Conflict; row.ticked = false;
                row.conflict = "The mapping can't have this name yet: " + reason + ".";
            }
        if(!second && row.action==NameProposal::Action::Rename && row.source==NameProposal::Source::Code) {
            row.ticked=false;
            row.conflict="The mapping has "+row.current_name+" at this address, and the code here is the code of "+context(row)+". Tick this name to replace the one in the mapping.";
        }
        if(!second && address_counts[row.rva]>1) {
            row.action=NameProposal::Action::Conflict;row.ticked=false;row.selectable=false;
            row.conflict="For "+context(row)+", several original symbols have this address. Open Pair with for the rebuilt symbol and choose its original symbol.";
        } else if(!row.current) {
            const auto after=std::ranges::upper_bound(extents,row.rva,{},&Extent::start);
            if(after!=extents.begin() && std::prev(after)->end>row.rva) {
                row.action=NameProposal::Action::Conflict;row.ticked=false;row.selectable=false;
                row.conflict="The address for "+context(row)+" is inside "+std::prev(after)->symbol->name+". Open that original symbol in the mapper and correct its size before comparing again.";
            }
        }
        if (row.current && row.selectable && !second) {
            if (const auto reason=reviewed_names.refusal(*row.current,row.current_name,row.proposed,row.objects.empty()?std::string_view{}:std::string_view(row.objects.front().path)); !reason.empty()) {
                row.action=NameProposal::Action::Conflict;row.ticked=false;row.selectable=false;row.conflict=reason;
            }
        }
        for(const auto& target:row.prior_targets) {
            ++out.work;const auto known=by_id.find(target.first);if(known==by_id.end() || !known->second->rva)continue;
            const auto& symbol=*known->second;std::optional<std::uint64_t> end;
            if(symbol.size)end=std::uint64_t(symbol.rva->value)+*symbol.size;
            else if(const auto owner=contributions.find(symbol.contribution_id);owner!=contributions.end())end=std::uint64_t(owner->second->rva.value)+owner->second->size;
            if(end && target.second>=symbol.extent_start().value && target.second<*end && (row.rva<symbol.extent_start().value || row.rva>=*end)) {
                row.action=NameProposal::Action::Conflict;row.selectable=false;row.ticked=false;
                row.conflict=context(row)+" would put the name outside "+symbol.name+"'s stored range. Open Pair with for this rebuilt symbol and review its original target.";
            }
        }
        row.rebinds = shared_rebinds[row.rva];
        out.rows.push_back(std::move(row));
    }
    out.digest = sha256(name_proposals_json(out).dump());
    return out;
}
std::uint64_t claimed_size(const SymbolInput& original, const SymbolInput& yours, const ToolchainProfile& profile) {
    if(profile.names!=NameScheme::Watcom || original.storage!=Storage::Code || original.lead!=yours.lead || yours.size==0
        || yours.size>=original.size || yours.bytes.size()<yours.size || original.bytes.size()<yours.size)return original.size;
    std::vector<bool> operand(static_cast<std::size_t>(yours.size));
    for(const auto* side:{&original,&yours})for(const auto& field:side->references)
        for(std::uint64_t at=field.offset;at<std::min<std::uint64_t>(yours.size,std::uint64_t(field.offset)+4);++at)operand[static_cast<std::size_t>(at)]=true;
    for(std::size_t at=0;at<operand.size();++at)if(!operand[at] && original.bytes[at]!=yours.bytes[at])return original.size;
    return yours.size;
}
void protect_name_proposals(NameProposalPlan& plan, std::span<const NameComparisonRange> compared) {
    struct Range { std::uint32_t start; std::uint64_t end; std::string_view name; };
    std::vector<Range> ranges;
    for(const auto& range:compared)if(range.size)ranges.push_back({range.rva,std::uint64_t(range.rva)+range.size,range.name});
    std::ranges::sort(ranges,{},&Range::start);
    for(std::size_t i=1;i<ranges.size();++i)if(ranges[i-1].end>ranges[i].end) {
        ranges[i].end=ranges[i-1].end;ranges[i].name=ranges[i-1].name;
    }
    bool changed=false;
    for(auto& row:plan.rows)if(!row.current && row.selectable) {
        const auto after=std::ranges::upper_bound(ranges,row.rva,{},&Range::start);
        if(after==ranges.begin() || std::prev(after)->end<=row.rva)continue;
        row.action=NameProposal::Action::Conflict;row.ticked=false;row.selectable=false;
        row.conflict="The address for "+context(row)+" is inside "+std::string(std::prev(after)->name)+"'s compared bytes. Open that original symbol in the mapper and review its size before exporting name proposals again.";
        changed=true;
    }
    if(changed){plan.digest.clear();plan.digest=sha256(name_proposals_json(plan).dump());}
}
void guard_name_proposals(NameProposalPlan& plan, std::vector<NameProposal::ObjectStamp> objects, std::string root) {
    plan.comparison_objects.clear();plan.comparison_root=std::move(root);
    std::unordered_set<std::string> seen;
    for(auto& object:objects) {++plan.work;if(seen.insert(object.path).second)plan.comparison_objects.push_back(std::move(object));}
    plan.digest.clear();plan.digest=sha256(name_proposals_json(plan).dump());
}
nlohmann::json name_proposals_json(const NameProposalPlan& plan) {
    nlohmann::json rows = nlohmann::json::array();
    for (const auto& row : plan.rows) {
        auto evidence = nlohmann::json::array();
        for (const auto& e : row.evidence) evidence.push_back({{"function", e.function}, {"field_address", e.field_address}, {"instruction", e.instruction}, {"row", e.row}});
        auto rebound = nlohmann::json::array();
        if(row.rebinds)for(std::size_t i=0;i<std::min<std::size_t>(8,row.rebinds->size());++i)rebound.push_back((*row.rebinds)[i]);
        auto objects = nlohmann::json::array();
        for (const auto& object : row.objects) objects.push_back({{"path", object.path}, {"size", object.size}, {"time", object.time}});
        rows.push_back({{"index", rows.size()}, {"objects", objects}, {"kind", row.kind == SymbolKind::Function ? "function" : "data"}, {"rva", row.rva}, {"proposed", row.proposed}, {"current", row.current_name},
            {"binding", row.binding == SymbolBinding::Local ? "local" : "external"}, {"size", row.size ? nlohmann::json(*row.size) : nlohmann::json(nullptr)}, {"second_name_of", row.second_name_of},
            {"source", row.source == NameProposal::Source::Relocation ? "relocation" : row.source == NameProposal::Source::Code ? "code" : "definition"},
            {"selectable", row.selectable}, {"ticked", row.ticked}, {"reason", row.conflict}, {"occurrences", row.occurrences}, {"rebind_count", row.rebinds ? row.rebinds->size() : 0}, {"rebinds", rebound}, {"evidence", evidence}});
    }
    auto objects=nlohmann::json::array();
    for(const auto& object:plan.comparison_objects)objects.push_back({{"path",object.path},{"size",object.size},{"time",object.time}});
    return {{"digest", plan.digest}, {"mapping_digest", plan.mapping_digest}, {"mapping_guard",plan.mapping_guard}, {"image_sha256", plan.image_sha256}, {"rows", rows}, {"withheld",plan.withheld},
        {"comparison_objects",objects},{"comparison_root",plan.comparison_root}};
}
std::string name_proposals_csv(const NameProposalPlan& plan, const PeImage& image) {
    if(plan.mapping_guard.empty())throw ValidationError("Compare again in image mode before exporting name proposals.");
    std::string out = "address,name,kind,current,ticked,object,object_size,object_time,selectable,reason,objects,proposal_record,mapping_guard,binding,size,second_name_of\n";
    for (const auto& row : plan.rows) {
        const auto object = row.objects.empty() ? NameProposal::ObjectStamp{} : row.objects.front();
        // The names list replaces a name only when it is told to, so such a row is the user's to tick.
        const bool rename = row.ticked && row.action == NameProposal::Action::Rename;
        const auto ticked = row.ticked && !rename;
        const auto reason = rename ? "The mapping has " + row.current_name + " at this address. " + std::string(rename_is_your_choice)
            : row.conflict.empty() && ticked ? shown_by(row) : row.conflict;
        // A build that does not know these columns would add an external name, or skip the second one.
        const bool newer = row.binding == SymbolBinding::Local || !row.second_name_of.empty();
        auto objects = nlohmann::json::array();
        for (const auto& stamp : row.objects) objects.push_back({{"path",stamp.path},{"size",stamp.size},{"time",stamp.time}});
        out += hex(image.image_base() + row.rva) + ',' + quote(row.proposed) + ','
            + (row.kind == SymbolKind::Function ? "function" : "data") + ',' + quote(row.current_name) + ','
            + (ticked ? "1" : "0") + ',' + quote(object.path) + ',' + object.size + ',' + object.time + ',' + (row.selectable ? "1" : "0") + ',' + quote(reason) + ',' + quote(objects.dump()) + ',' + std::string(newer ? name_record_with_binding : "name") + ',' + plan.mapping_guard
            + (row.binding == SymbolBinding::Local ? ",local," : ",external,") + (row.size ? std::to_string(*row.size) : "") + ',' + (row.second_name_of.empty() ? "" : quote(row.second_name_of)) + "\n";
    }
    for(const auto& object:plan.comparison_objects)
        out+=",,,,0,"+quote(object.path)+','+object.size+','+object.time+",0,,,comparison-object,,,,\n";
    if(!plan.comparison_root.empty())out+=",,,,0,"+quote(plan.comparison_root)+",,,0,,,comparison-folder,,,,\n";
    return out;
}
NamesListPlan selected_names(const Project& project, const PeImage& image, const NameProposalPlan& plan,
                              std::span<const std::size_t> selected) {
    require_converted_relocations(project);
    if (image.sha256() != plan.image_sha256)
        throw ValidationError("The mapping changed. Compare again before applying names.");
    auto file = selected_names_file(plan.rows, image, selected);
    file.comparison_objects=plan.comparison_objects;file.comparison_root=plan.comparison_root;file.comparison_mapping_guard=plan.mapping_guard;
    // Legacy synthetic sources used positions in the full review. Never reuse their IDs for compact records.
    file.sha256 = sha256("diffzilla apply names source 2\n" + file.sha256 + plan.digest);
    auto out = plan_names_list(project, image, file, "Apply names", nullptr, true);
    return out;
}
bool apply_names(ProjectEditor& editor, const PeImage& image, const NameProposalPlan& plan,
                  std::span<const std::size_t> selected) {
    const auto names = selected_names(editor.draft(), image, plan, selected);
    return apply_names_list(editor, names, "Apply names in the mapping", nullptr, &image);
}
} // namespace diffzilla::diff
