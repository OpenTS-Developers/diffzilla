#include "diff_shared_input_limit.hpp"
#include "diff_unnamed_data.hpp"
#include "diff_repeated_bases.hpp"
#include "diff_annotation_json.hpp"
#include "diff_library_paths.hpp"
#include "diff_image_store.hpp"
#include "diff_linked_json.hpp"
#include "diff_report_json.hpp"
#include "diff_linked_todo.hpp"
#include "diff_link_file_symbol_masks.hpp"
#include "diff_linked_workbench.hpp"
#include "diff_link_symbol_cli.hpp"
#include "diff_numbered_links.hpp"
#include "diff_link_objects_json.hpp"
#include "diff_link_inputs_draft.hpp"
#include "project_transaction.hpp"
#include "diff_generated_json.hpp"
#include "diff_replicas_json.hpp"
#include "diff_records_json.hpp"
#include "diffzilla/diff_generated.hpp"
#include "diff_cli.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diff_project.hpp"
#include "diff_image_masks.hpp"
#include "named_index.hpp"
#include "diff_project_bytes.hpp"
#include "diff_mask_json.hpp"
#include "diff_padding_json.hpp"
#include "diff_report_project.hpp"
#include "diff_image_mode.hpp"
#include "diff_report_package.hpp"
#include "diffzilla/diff_package.hpp"
#include "diff_package_replicated.hpp"
#include "diffzilla/diff_pdb.hpp"
#include "diffzilla/diff_unified.hpp"
#include "diff_rebuilt_input.hpp"
#include "diff_type_evidence_json.hpp"
#include "json.hpp"
#include "import_io.hpp"
#include "recorded_build.hpp"
#include "type_build_cli.hpp"

#include <charconv>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <set>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace diffzilla::detail {
namespace {
std::filesystem::path path(std::string_view value)
{
    return std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(value.data()), value.size()));
}
std::string line_text(const std::optional<diff::Line>& line)
{
    if (!line) return {};
    std::ostringstream text;
    text.exceptions(std::ios::badbit|std::ios::failbit);
    text << std::hex << std::setw(6) << std::setfill('0') << line->offset << ": " << diff::line_tokens_text(*line);
    return text.str();
}
std::string safe_text(std::string_view value)
{
    std::string text;
    constexpr char digits[] = "0123456789abcdef";
    for (unsigned char c : value) {
        if (c < 32 || c == 127) { text += "\\x"; text += digits[c >> 4]; text += digits[c & 15]; }
        else text += static_cast<char>(c);
    }
    return text;
}
struct OutputOptions {
    std::string format, score;
    std::optional<double> threshold;
    std::size_t row_limit = 8192;
    std::optional<bool> masks;
    std::optional<diff::PaddingPolicy> padding;
    bool show_padding=false;
    std::string data_scope="auto";
};
diff::UnitTypeServers selected_unit_types(const std::map<std::string,std::string>& options)
{
    const auto file=checked_import_path(path(options.at("--type-pdb-map")));
    return diff::parse_unit_type_servers(read_import_file(file,512*1024),file.parent_path());
}
// One-symbol comparisons can also print their rows as a unified diff.
OutputOptions output_options(const std::map<std::string,std::string>& options,bool unified=false)
{
    OutputOptions result{options.contains("--format") ? options.at("--format") : "text",
        options.contains("--score") ? options.at("--score") : "strict", {}};
    if (result.format == "unified" && !unified)
        throw ValidationError("Unified diff output needs a one-symbol comparison (--symbol)");
    if (result.format == "todo" && !(options.contains("--mode") && options.at("--mode") == "linked"))
        throw ValidationError("The todo format needs linked mode (--mode linked)");
    if (result.format != "text" && result.format != "json" && result.format != "unified" && result.format != "todo")
        throw ValidationError("Diff format must be text, json, unified or todo");
    if (result.score != "strict" && result.score != "code-only") throw ValidationError("Diff score must be strict or code-only");
    if(options.contains("--masks")) {
        const auto& value=options.at("--masks");
        if(value!="on" && value!="off")throw ValidationError("Diff masks must be on or off");
        result.masks=value=="on";
    }
    if(options.contains("--padding"))result.padding=diff::parse_padding_policy(options.at("--padding"));
    result.show_padding=options.contains("--show-padding");
    if(options.contains("--data-scope"))result.data_scope=options.at("--data-scope");
    if(result.data_scope!="auto" && result.data_scope!="record" && result.data_scope!="allocation")
        throw ValidationError("Diff data scope must be auto, record or allocation");
    if (options.contains("--fail-under")) {
        const auto& value = options.at("--fail-under"); std::size_t used = 0;
        try { result.threshold = std::stod(value,&used); } catch (const std::exception&) { throw ValidationError("Invalid diff threshold"); }
        if (used != value.size() || !std::isfinite(*result.threshold) || *result.threshold < 0 || *result.threshold > 100)
            throw ValidationError("Diff threshold must be 0..100");
    }
    if (options.contains("--row-limit")) {
        const auto& value = options.at("--row-limit");
        const auto parsed = std::from_chars(value.data(),value.data()+value.size(),result.row_limit);
        if (parsed.ec != std::errc{} || parsed.ptr != value.data()+value.size() || result.row_limit > 100000)
            throw ValidationError("Diff row limit must be an integer from 0 to 100000");
    }
    return result;
}
nlohmann::json archive_member_json(const diff::Archive& archive,std::size_t index){
    const auto& member=archive.members()[index];
    return {{"sha256",archive.sha256()},{"member_identity",member.identity},{"member_name",member.name},
        {"member_index",index},{"member_sha256",member.sha256},{"header_offset",member.header_offset},
        {"data_offset",member.data_offset},{"size",member.size}};
}
nlohmann::json archive_source_json(const diff::RebuiltInput& input){
    if(!input.archive)return nullptr;
    return archive_member_json(*input.archive,*input.member);
}
std::optional<std::string_view> archive_selector(const std::map<std::string,std::string>& options){
    if(options.contains("--archive-member"))return options.at("--archive-member");return {};
}
// The symbol that chooses among library members of the same name: the rebuilt
// definition when --base-symbol gives it, else the original's linkage name.
std::string_view member_symbol(const std::map<std::string,std::string>& options,std::string_view linkage){
    return options.contains("--base-symbol")?std::string_view(options.at("--base-symbol")):linkage;
}
// A library with no --archive-member: the member that its linker index, or in an
// OMF library its modules, give for the symbol. An import record throws ImportRecordSelected, as with --archive-member.
diff::RebuiltInput capture_by_symbol(const diff::Archive& archive,const std::filesystem::path& file,std::string_view symbol,
                                     const diff::RebuiltInputLimits& limits){
    const auto bytes=file.u8string();
    const auto library=safe_text(std::string(bytes.begin(),bytes.end()));
    const auto shown=safe_text(symbol);
    const auto found=archive.defining_members(symbol);
    if(!found.indexed)
        throw ValidationError(library+" is a library with no linker index, so the member that defines "+shown+
                              " is unknown. Pass --archive-member to choose the member.");
    if(!found.usable)
        throw ValidationError("The linker index of the library "+library+" cannot be used for "+shown+
                              ": it is malformed, or an entry for the symbol starts no member. Pass --archive-member to choose the member.");
    if(found.members.empty()){
        std::string unread;
        constexpr std::size_t shown_unread=10;
        for(std::size_t n=0;n<found.unread.size()&&n<shown_unread;++n)unread+=(n?", ":"")+safe_text(archive.members()[found.unread[n]].name);
        if(found.unread.size()>shown_unread)unread+=" and "+std::to_string(found.unread.size()-shown_unread)+" more";
        throw ValidationError("No member of the library "+library+" defines "+shown+(archive.omf()?"":" in its linker index")+
                              (unread.empty()?".":". These modules could not be read: "+unread+".")+
                              " Pass --archive-member to choose the member.");
    }
    const auto label=[&](std::size_t index){
        const auto& member=archive.members()[index];
        auto text="id:"+member.identity+" ("+safe_text(member.name);
        if(member.import)text+=", import record for "+safe_text(member.import->symbol);
        return text+")";
    };
    if(found.members.size()>1){
        constexpr std::size_t shown_members=10;
        std::string message=std::to_string(found.members.size())+" members of the library "+library+" define "+shown+":";
        for(std::size_t n=0;n<found.members.size()&&n<shown_members;++n)message+=(n?", ":" ")+label(found.members[n]);
        if(found.members.size()>shown_members)message+=" and "+std::to_string(found.members.size()-shown_members)+" more";
        throw ValidationError(message+". Pass --archive-member to choose one.");
    }
    const auto index=found.members.front();
    if(const auto& member=archive.members()[index];member.kind==diff::ArchiveMemberKind::ShortImport){
        // An index entry that disagrees with the record is not trusted. A linkage name is the
        // record's own symbol or that with __imp_ before it, never the DLL's export name.
        const auto own=member.import&&(symbol==member.import->symbol||
            (symbol.starts_with("__imp_")&&symbol.substr(6)==member.import->symbol));
        if(!own)
            throw ValidationError("The linker index of the library "+library+" gives "+label(index)+" for "+shown+
                                  ", but that import record does not import it. Pass --archive-member to choose the member.");
        throw diff::ImportRecordSelected(archive,index);
    }
    return diff::capture_rebuilt_member(archive,index,nullptr,limits);
}
diff::RebuiltInput capture_selected(const std::filesystem::path& file,const std::map<std::string,std::string>& options,
                                    std::string_view linkage,std::string_view compiler){
    diff::RebuiltInputLimits limits{.object=diff::object_limits(compiler)};
    if(const auto selector=archive_selector(options))
        return diff::capture_rebuilt_input(file,selector,nullptr,limits,member_symbol(options,linkage));
    const auto symbol=member_symbol(options,linkage);
    if(symbol.empty())return diff::capture_rebuilt_input(file,{},nullptr,limits);
    // One read decides whether the file is a library, so the check and the parse see the same bytes.
    // The path and symbol are charged as capture_rebuilt_input charges them.
    const auto remaining=diff::rebuilt_input_allowance(file,{},symbol,limits);
    limits.object.retained_bytes=std::min(limits.object.retained_bytes,remaining);
    limits.archive.retained_bytes=std::min(limits.archive.retained_bytes,remaining);
    limits.retained_bytes=remaining;
    auto loaded=diff::load_object_or_archive(file,limits.object,limits.archive);
    if(auto* object=std::get_if<diff::Object>(&loaded))return {std::move(*object),{},{}};
    return capture_by_symbol(std::get<diff::Archive>(loaded),file,symbol,limits);
}
// The library member chosen for the symbol is an import record. LINK makes its
// thunk and IAT slot, so the symbol is not compared, as a linked report says of a
// thunk no object supplies. Exit 3: there is no score to pass.
int print_import_record(const diff::ImportRecordSelected& selected,const std::map<std::string,std::string>& options,
                        std::string_view source){
    const auto output=output_options(options,true);
    const auto& member=selected.archive.members()[selected.member];
    const auto& record=*member.import;
    const auto message=std::string(selected.what())+" Compare the import with --mode linked (Imports).";
    const auto& symbol=options.at("--symbol");
    if(output.format=="json"){
        // An OMF import definition has no hint and doesn't say what is imported.
        const auto type=record.omf?nlohmann::json(nullptr):nlohmann::json(record.type==0?"code":record.type==1?"data":"const");
        nlohmann::json value{{"source",std::string(source)},{"symbol",symbol},{"state","not compared"},
            {"reason","supplied by the linker"},{"message",message},
            {"base_archive",archive_member_json(selected.archive,selected.member)},
            {"import_record",{{"dll",record.dll},{"symbol",record.symbol},
                {"import_name",record.by_ordinal()?nlohmann::json(nullptr):nlohmann::json(record.import_name)},
                {"by_ordinal",record.by_ordinal()},
                {"ordinal",record.by_ordinal()?nlohmann::json(record.ordinal_or_hint):nlohmann::json(nullptr)},
                {"hint",record.by_ordinal()||record.omf?nlohmann::json(nullptr):nlohmann::json(record.ordinal_or_hint)},
                {"type",type}}}};
        std::cout<<value.dump(2,' ',false,nlohmann::json::error_handler_t::replace)<<'\n';
    }else
        std::cout<<safe_text(symbol)<<": not compared, supplied by the linker\n"<<safe_text(message)<<'\n';
    if(!std::cout)throw ValidationError("Cannot write the comparison output");
    return 3;
}
diff::RebuiltInput with_selected_type_pdb(diff::RebuiltInput input, const std::map<std::string, std::string>& options)
{
    if (!options.contains("--type-pdb"))
        return input;
    return diff::capture_rebuilt_type_server(std::move(input), path(options.at("--type-pdb")));
}
using diff::type_evidence_json;
nlohmann::json score_json(const std::optional<double>& value){return value?nlohmann::json(*value):nlohmann::json(nullptr);}
using diff::report_detail::mask_binding_json;
using diff::report_detail::masked_measures_json;

int print_diff(const diff::SymbolInput& target, const diff::SymbolInput& base, const diff::Result& physical,
    const diff::CompareOptions& comparison_options, const OutputOptions& output, nlohmann::json context,
    const diff::ProjectMaskBinding* binding=nullptr,std::string_view hint_profile={})
{
    const auto& result=diff::scored_result(physical);
    const auto& displayed=output.show_padding?physical:result;
    const auto strict=diff::strict_score(physical),code_only=diff::code_only_score(physical);
    const auto unmasked_strict=diff::strict_score(physical,false),unmasked_code_only=diff::code_only_score(physical,false);
    const auto percentage=[](const auto& value){return value?diff::format_percent(*value)+"%":"n/a";};
    if (binding && !binding->warnings.empty()) {
        if (output.format == "json") context["warnings"] = binding->warnings;
        else for (const auto& warning : binding->warnings) std::cout << safe_text(warning) << '\n';
    }
    // Saved decisions that no longer apply need the reader's action, so the text says so before anything else.
    std::string stranded;
    if (const auto found = context.find("stranded_object_decisions"); found != context.end() && found->is_array() && !found->empty()) {
        std::string names;
        for (const auto& decision : *found) names += (names.empty() ? "" : ", ") + decision.at("name").get<std::string>();
        stranded = std::to_string(found->size()) + " pairs and masks saved for an object before it had a module no longer apply: " +
                   safe_text(names) + '\n';
    }
    if (output.format == "unified") {
        std::cout << stranded;
        // A preamble before "---" is ignored by patch tools.
        std::cout << safe_text(target.name) << " <-> " << safe_text(base.name) << ": " << percentage(strict)
                  << " strict; " << percentage(code_only) << " code-only" << (result.complete ? "" : "; INCOMPLETE")
                  << '\n';
        diff::UnifiedDiffOptions unified;
        // An original-image pair has two original sides.
        const auto pair = context.value("source", std::string{}) == "original-pair";
        const auto target_label = "original/" + target.name, base_label = (pair ? "original/" : "rebuilt/") + base.name;
        unified.target_label = target_label;
        unified.base_label = base_label;
        unified.row_count = displayed.row_count;
        std::cout << diff::unified_diff(displayed.rows, unified);
    } else if (output.format == "json") {
        context["target_bytes"] = target.size;
        context["base_bytes"] = base.size;
        context["score"] = output.score;
        context["data_padding_analysis"]=comparison_options.analyze_data_padding;
        context["generated_name_hint_version"]=diff::generated_name_hint_version;
        context["generated_name_hints"]={{"target",diff::generated_name_hint_json(target.name,hint_profile)},
            {"base",diff::generated_name_hint_json(base.name,hint_profile)}};
        context["score_basis"]=result.masked?(physical.policy?"masked-and-padding":"masked"):(physical.policy?"padding":"raw");
        context["padding_policy"]=diff::padding_policy_name(comparison_options.padding);
        context["show_padding"]=output.show_padding;
        context["physical_comparison"]={{"strict_percent",physical.strict_percent},{"code_only_percent",physical.code_only_percent},
            {"row_count",physical.row_count},{"rows_complete",physical.rows_complete()}};
        context["objdiff_extent_inference"]=false;
        context["effective_strict_percent"]=score_json(strict);context["effective_code_only_percent"]=score_json(code_only);
        context["masked_measures"]=masked_measures_json(result.masked);
        context["mask_binding"]=binding?mask_binding_json(*binding):nlohmann::json(nullptr);
        context["padding_analysis"]=diff::padding_analysis_json(result.padding,physical.policy!=nullptr);
        context["fail_under"] = output.threshold ? nlohmann::json(*output.threshold) : nlohmann::json(nullptr);
        nlohmann::json rows = nlohmann::json::array();
        for (const auto& row : displayed.rows) rows.push_back({{"change", static_cast<int>(row.change)},
            {"target", row.target ? nlohmann::json(line_text(row.target)) : nlohmann::json(nullptr)},
            {"base", row.base ? nlohmann::json(line_text(row.base)) : nlohmann::json(nullptr)}, {"causes", row.causes},
            {"encoding", row.encoding.empty() ? nlohmann::json(nullptr) : nlohmann::json(row.encoding)},
            {"masked_change",row.masked_change?nlohmann::json(static_cast<int>(*row.masked_change)):nlohmann::json(nullptr)},
            {"masked_causes",row.masked_causes},{"target_masked_bytes",row.target_masked_bytes},{"base_masked_bytes",row.base_masked_bytes},
            {"target_offset",row.target?nlohmann::json(row.target->offset):nlohmann::json(nullptr)},
            {"base_offset",row.base?nlohmann::json(row.base->offset):nlohmann::json(nullptr)},
            {"target_length",row.target?nlohmann::json(row.target->length):nlohmann::json(nullptr)},
            {"base_length",row.base?nlohmann::json(row.base->length):nlohmann::json(nullptr)},
            {"target_source_line",row.target && row.target->source_line?nlohmann::json(*row.target->source_line):nlohmann::json(nullptr)},
            {"base_source_line",row.base && row.base->source_line?nlohmann::json(*row.base->source_line):nlohmann::json(nullptr)},
            {"note",row.note.empty()?nlohmann::json(nullptr):nlohmann::json(row.note)}});
        context["weak_reference_rules"]={{"version",diff::weak_reference_rule_version},
            {"resolver_contracts",true},{"link_resolution",false},{"native_projections",context.value("source",std::string{})=="saved"
                || (context.value("source",std::string{})=="package" && context.value("weak_externals",false))}};
        context["link_alias_rules"]={{"version",diff::link_alias_rule_version}};
        context["absolute_reference_rules"]={{"version",diff::absolute_reference_rule_version},{"seh_fs_zero",true},
            {"toolchain",comparison_options.toolchain.empty()?nlohmann::json(nullptr):nlohmann::json(comparison_options.toolchain)}};
        const auto& criteria = comparison_options.criteria;
        const auto filler = [](const diff::SymbolInput& input) {
            nlohmann::json ranges = nlohmann::json::array();
            for (const auto& r : input.unreachable_filler) ranges.push_back({{"offset",r.offset},{"size",r.size}});
            return ranges;
        };
        nlohmann::json data = nullptr;
        if (result.data_statistics) {
            const auto& s = *result.data_statistics;
            data = {{"state",diff::data_state_name(s.state)}, {"fully_matched",s.fully_matched()},
                {"target_bytes",s.target_bytes}, {"base_bytes",s.base_bytes},
                {"value_bytes",s.value_bytes}, {"equal_value_bytes",s.equal_value_bytes},
                {"relocation_bytes",s.relocation_bytes}, {"equal_relocation_bytes",s.equal_relocation_bytes},
                {"target_only_bytes",s.target_only_bytes}, {"base_only_bytes",s.base_only_bytes},
                {"reserved_bytes",s.reserved_bytes}, {"equal_reserved_bytes",s.equal_reserved_bytes},
                {"target_fields",s.target_fields}, {"base_fields",s.base_fields}, {"fields",s.fields},
                {"equal_fields",s.equal_fields}, {"mapping_only_fields",s.mapping_only_fields},
                {"missing_target_fields",s.missing_target_fields}, {"missing_base_fields",s.missing_base_fields},
                {"different_fields",s.different_fields}, {"bss_geometry",s.bss_geometry}};
        }
        if(result.code_statistics){const auto& c=*result.code_statistics;
            context["code_statistics"]={{"target_bytes",c.target_bytes},{"base_bytes",c.base_bytes},{"target_instructions",c.target_instructions},
                {"base_instructions",c.base_instructions},{"penalty",c.penalty},{"maximum_penalty",c.maximum_penalty},
                {"strict_percent",c.strict_percent},{"code_only_percent",c.code_only_percent}};
        }else context["code_statistics"]=nullptr;
        context["data_statistics"] = std::move(data);
        context["row_count"] = displayed.row_count;
        context["rows_complete"] = displayed.rows_complete();
        context["row_limit"] = comparison_options.row_limit;
        context.update({{"schema_version",1}, {"symbol_id",target.native_symbol}, {"member_id",target.native_member},
            {"emission_id",target.native_emission}, {"target_name",target.name}, {"base_name",base.name},
            {"strict_percent",score_json(unmasked_strict)}, {"code_only_percent",score_json(unmasked_code_only)}, {"complete",result.complete},
            {"extent_confirmed",result.extent_confirmed}, {"placement_matches",result.placement_matches},
            {"mapping_causes",result.established_causes},
            {"criteria", {{"name",criteria.name}, {"mapped_address",criteria.mapped_address}, {"data_value",criteria.data_value},
                {"addend",criteria.addend}, {"storage",criteria.storage}, {"type",criteria.type}, {"relax_externals",criteria.relax_externals}}},
            {"diagnostics",result.diagnostics}, {"annotations",diff::annotations_json<nlohmann::json>(result.annotations)}, {"rows",std::move(rows)},
            {"target_unreachable_filler",filler(target)}, {"base_unreachable_filler",filler(base)}});
        if (result.bytes_match_size_unknown) context["state"] = "bytes-match";
        if (!result.extent_settled_by.empty()) context["extent_settled_by"] = result.extent_settled_by;
        if (result.repeated_base_flag_ignored) context["repeated_base_flag_ignored"] = true;
        std::cout << context.dump(2,' ',false,nlohmann::json::error_handler_t::replace) << '\n';
    } else {
        if (context.at("source").get_ref<const nlohmann::json::string_t&>() == "package") std::cout << "Package " << context.at("export_id").get<std::string>()
            << " | unit " << safe_text(context.at("unit_id").get<std::string>()) << '\n';
        std::cout << safe_text(target.name) << " <-> " << safe_text(base.name) << '\n'
            << percentage(unmasked_strict) << " strict; " << percentage(unmasked_code_only) << " code-only; "
            << (result.bytes_match_size_unknown ? "bytes match (size unknown)" : result.extent_confirmed ? "confirmed extents" : "extent unconfirmed") << '\n' << stranded;
        if(context.value("byte_basis",std::string{})=="compiler-preimage-v1")
            std::cout<<"Compiler-preimage byte basis; original PE identity is still raw\n";
        if (context.contains("base_type_evidence") && !context.at("base_type_evidence").at("pdb_sha256").is_null())
            std::cout << "PDB type evidence " << context.at("base_type_evidence").at("pdb_sha256").get<std::string>()
                      << '\n';
        if(context.contains("data_record_scope") && !context.at("data_record_scope").is_null()) {
            const auto& scope=context.at("data_record_scope");
            std::cout<<"Data scope "<<scope.at("selected_scope").get<std::string>()<<"; allocations "
                <<scope.at("target").at("allocation_bytes")<<" / "<<scope.at("base").at("allocation_bytes")
                <<" B; unclassified tails "<<scope.at("target").at("unclassified_trailing_bytes")<<" / "
                <<scope.at("base").at("unclassified_trailing_bytes")<<" B (all bytes retained)\n";
        }
        if(physical.policy)std::cout<<"Padding "<<diff::padding_policy_name(comparison_options.padding)<<"; physical "
            <<diff::format_percent(physical.strict_percent)<<"% strict; "<<(output.show_padding?"physical":"logical")<<" rows\n";
        if(binding && !binding->decisions.empty()) {
            std::cout<<"Masks "<<(binding->enabled?"on":"off")<<": target "<<binding->target.masked_bytes<<" B; rebuilt "<<binding->base.masked_bytes<<" B\n";
            if(binding->target.masked_bytes || binding->base.masked_bytes) {
                std::cout<<"Mask kinds (counts can overlap):\n";
                for(unsigned i=0;i<binding->target.bytes_by_kind.size();++i)
                    if(binding->target.bytes_by_kind[i] || binding->base.bytes_by_kind[i])
                        std::cout<<"  "<<diff_mask_kind_name(static_cast<DiffMaskKind>(i))<<": target "<<binding->target.bytes_by_kind[i]
                            <<" B; rebuilt "<<binding->base.bytes_by_kind[i]<<" B\n";
                std::set<std::string_view> applied;
                for(const auto* resolution:{&binding->target,&binding->base})for(const auto& item:resolution->applied)applied.insert(item.decision.id);
                for(const auto& mask:binding->decisions)if(applied.contains(mask.id))std::cout<<"mask "<<safe_text(mask.id)<<": "<<safe_text(mask.note)<<'\n';
            }
            for(const auto& [id,finding]:binding->usefulness)
                if(finding.state==diff::MaskDecisionState::NoLongerNeeded)std::cout<<"mask "<<safe_text(id)<<": no longer needed in this comparison\n";
                else if(finding.state==diff::MaskDecisionState::MatchesHere)std::cout<<"mask "<<safe_text(id)<<": matches here; complete decision not assessed\n";
                else if(finding.state==diff::MaskDecisionState::Unknown)std::cout<<"mask "<<safe_text(id)<<": usefulness unknown\n";
            if(result.masked)std::cout<<"Effective: "<<percentage(strict)<<" strict; "<<percentage(code_only)<<" code-only (raw measures above)\n";
            for(const auto& [label,resolution]:{std::pair{"target",&binding->target},std::pair{"rebuilt",&binding->base}})
                for(const auto& f:resolution->findings)if(f.state!=diff::MaskResolutionState::Applied && f.state!=diff::MaskResolutionState::Disabled
                    && f.state!=diff::MaskResolutionState::OtherSide && f.state!=diff::MaskResolutionState::OtherUnit && f.state!=diff::MaskResolutionState::OutsideScope)
                    std::cout<<"mask "<<label<<" "<<safe_text(f.id)<<": "<<diff::mask_resolution_state_name(f.state)<<'\n';
        }
        if (result.data_statistics) std::cout << diff::format_data_statistics(*result.data_statistics) << '\n';
        if (!displayed.rows_complete()) std::cout << "Rows retained: " << displayed.rows.size() << '/' << displayed.row_count << '\n';
        if (!result.complete) std::cout << "INCOMPLETE comparison\n";
        for (const auto& message : result.diagnostics) std::cout << "note: " << safe_text(message) << '\n';
        for (const auto& message : result.annotations) std::cout << "info: " << safe_text(diff::annotation_text(message)) << '\n';
        if(context.contains("replica_discovery"))for(const auto& candidate:context.at("replica_discovery").at("candidates"))
            std::cout<<"Possible replicated constant "<<safe_text(candidate.at("name").get<std::string>())
                <<"; equal initial bytes; review required (scores and export unchanged)\n";
        for (const auto& row : displayed.rows) {
            const auto source=[](const std::optional<diff::Line>& line) {
                return line && line->source_line ? "  ; line " + std::to_string(*line->source_line) : std::string{};
            };
            std::cout << (row.masked_change.value_or(row.change) == diff::Change::Equal ? "  " : "! ") << safe_text(line_text(row.target))
                << source(row.target) << " | " << safe_text(line_text(row.base)) << source(row.base);
            if(row.target_masked_bytes || row.base_masked_bytes)std::cout<<" [masked "<<row.target_masked_bytes<<"/"<<row.base_masked_bytes<<" B]";
            std::cout<<'\n';
        }
    }
    if (!std::cout) throw ValidationError("Cannot write diff output");
    if (output.threshold && (!result.complete || !result.extent_confirmed || !result.placement_matches
        || !(output.score=="strict"?strict:code_only) || *(output.score=="strict"?strict:code_only)<*output.threshold)) return 3;
    // Exit 3 when the comparison found something: a byte or field that differs, analysis it couldn't finish, or
    // storage of another kind. A size nobody confirmed, at 100, is not a finding.
    if (!result.complete || !result.placement_matches || !strict || *strict < 100) return 3;
    return 0;
}
// What the output and gate need from a report; a cached report stores exactly this.
struct ReportOutput {
    std::string json,text;
    std::optional<double> strict,code_only;
    bool threshold_ready=false;
    std::size_t unreadable=0;
    std::size_t findings=0;
    std::size_t unproven=0; // Scopes marked exact that failed the exact check; the report is still written.
};
ReportOutput report_output(const diff::ProjectReport& report){
    const auto& totals=report.effective_totals?*report.effective_totals:report.totals;
    return {report.json,report.text,totals.strict_percent,totals.code_only_percent,report.threshold_ready,report.unreadable_units,totals.findings,report.unproven_exact_scopes};
}
int print_report(const ReportOutput& report,const OutputOptions& output,const std::map<std::string,std::string>& options){
    const auto score=output.score=="strict"?report.strict:report.code_only;
    const bool passed=report.threshold_ready&&score&&(!output.threshold||*score>=*output.threshold);
    std::string rendered;
    if(output.format=="json"){
        auto document=nlohmann::json::parse(report.json);
        document["gate"]={{"score",output.score},{"fail_under",output.threshold?nlohmann::json(*output.threshold):nlohmann::json(nullptr)},
            {"ready",report.threshold_ready},{"passed",passed}};
        rendered=document.dump(2,' ',false,nlohmann::json::error_handler_t::replace)+"\n";
    }else{
        rendered=report.text;
        if(output.threshold){std::ostringstream gate;gate.exceptions(std::ios::badbit|std::ios::failbit);gate<<"Gate: "<<output.score<<" >= "<<*output.threshold<<"%: "<<(passed?"pass":"fail")<<'\n';rendered+=gate.str();}
    }
    if(options.contains("--report"))write_report_new(path(options.at("--report")),rendered);
    std::cout<<rendered;
    if(!std::cout)throw ValidationError("Cannot write the report");
    // Exit 1 when an object could not be read, so part of the report was not compared, or when a scope marked exact
    // failed the exact check; otherwise exit 3 when the report found something: anything short of 100 strict over
    // what it compared.
    if(report.unreadable||report.unproven)return 1;
    return (output.threshold&&!passed) || report.findings || !report.strict || *report.strict<100 ?3:0;
}
int print_report(const diff::ProjectReport& report,const OutputOptions& output,const std::map<std::string,std::string>& options){
    return print_report(report_output(report),output,options);
}
// The running executable's bytes identify the comparison code behind a cached report.
std::string tool_identity(){
    const auto bytes=read_import_file(running_executable_path(),1024ull*1024*1024);
    return std::string("diffzilla ")+DIFFZILLA_VERSION+" "+sha256(bytes);
}
std::optional<ReportOutput> read_cached_report(const std::filesystem::path& file,const std::string& key){
    std::error_code error;
    if(!std::filesystem::is_regular_file(file,error))return std::nullopt;
    try{
        const auto document=nlohmann::json::parse(read_import_file(file,512ull*1024*1024));
        if(document.at("schema")!="diffzilla.diff-report-cache"||document.at("version")!=4||document.at("key")!=key)return std::nullopt;
        const auto percent=[&](const char* field){
            const auto& value=document.at(field);
            return value.is_null()?std::optional<double>{}:std::optional<double>{value.get<double>()};
        };
        return ReportOutput{document.at("json").get<std::string>(),document.at("text").get<std::string>(),
            percent("strict_percent"),percent("code_only_percent"),document.at("threshold_ready").get<bool>(),
            document.value("unreadable",std::size_t{0}),document.value("findings",std::size_t{0}),
            document.value("unproven",std::size_t{0})};
    }catch(const std::exception&){
        // A damaged entry is a miss; the recomputed report replaces it.
        return std::nullopt;
    }
}
void write_cached_report(const std::filesystem::path& file,const std::string& key,const ReportOutput& report){
    const auto percent=[](const std::optional<double>& value){return value?nlohmann::json(*value):nlohmann::json(nullptr);};
    const auto bytes=nlohmann::json{{"schema","diffzilla.diff-report-cache"},{"version",4},{"key",key},{"json",report.json},
        {"text",report.text},{"strict_percent",percent(report.strict)},{"code_only_percent",percent(report.code_only)},
        {"threshold_ready",report.threshold_ready},{"unreadable",report.unreadable},{"findings",report.findings},{"unproven",report.unproven}}.dump(-1,' ',false,nlohmann::json::error_handler_t::replace);
    auto temporary=file;temporary+=".tmp";
    std::error_code error;
    std::filesystem::create_directories(file.parent_path(),error);
    {
        std::ofstream out(temporary,std::ios::binary|std::ios::trunc);
        out.write(bytes.data(),static_cast<std::streamsize>(bytes.size()));
        if(!out.flush())error=std::make_error_code(std::errc::io_error);
    }
    if(!error)std::filesystem::rename(temporary,file,error);
    if(error){
        std::filesystem::remove(temporary,error);
        std::cerr<<"The report cache entry could not be written.\n";
    }
}

}
// Drafts the --link-inputs manifest for a relink from its MAP (plan P7).
int run_link_inputs_cli(const ProjectSnapshot& snapshot, const std::map<std::string, std::string>& options)
{
    const auto model = ProjectReadView::retain(ProjectRevision(snapshot));
    auto request = diff::default_link_inputs_options(model, path(options.at("--map")));
    if (options.contains("--rebuilt-root")) {
        request.rebuilt_root = path(options.at("--rebuilt-root"));
        request.library_root = request.rebuilt_root;
        request.more_library_roots = {request.rebuilt_root / "..", path(options.at("--map")).parent_path()};
        for (auto& folder : diff::project_library_folders(model))
            request.more_library_roots.push_back(std::move(folder));
    }
    if (options.contains("--library-root")) {
        request.more_library_roots.clear();
        std::istringstream roots(options.at("--library-root"));
        std::string root;
        for (bool first = true; std::getline(roots, root); first = false) {
            if (first) request.library_root = path(root);
            else request.more_library_roots.push_back(path(root));
        }
    }
    const auto map = diff::load_link_map(path(options.at("--map")));
    const auto draft = diff::draft_link_inputs(model, map, request);
    for (const auto& note : draft.notes)
        std::cerr << note << '\n';
    std::cerr << draft.origins << " MAP origins: " << draft.bound << " bound to units, " << draft.unbound
              << " listed without a unit, ";
    if (draft.imports)
        std::cerr << draft.imports << (draft.imports == 1 ? " import DLL" : " import DLLs") << " compared under Imports, ";
    std::cerr << draft.skipped << " skipped. Review the draft before use.\n";
    if (!draft.map_warning.empty())
        std::cerr << draft.map_warning << '\n';
    if (const auto missing = diff::missing_libraries_text(draft); !missing.empty())
        std::cerr << missing << " Add the library folder to library_paths in diff.toml, or give it with --library-root.\n";
    if (!options.contains("--out")) {
        std::cout << draft.json;
        return 0;
    }
    const auto out = path(options.at("--out"));
    std::error_code error;
    if (std::filesystem::exists(out, error) || error)
        throw ValidationError("Set --out to a new file path");
    std::ofstream file(out, std::ios::binary);
    file << draft.json;
    if (!file.flush())
        throw ValidationError("Cannot write the link-input draft");
    return 0;
}
int run_diff_report_cli(const ProjectSnapshot& snapshot,const std::map<std::string,std::string>& options)
{
    const auto output=output_options(options);diff::ProjectReportOptions request;
    if(options.contains("--type-pdb-map"))request.type_servers=selected_unit_types(options);
    request.discover_type_servers=options.contains("--discover-type-pdb");
    request.masks=output.masks;
    request.padding=output.padding;request.show_padding=output.show_padding;
    if(options.contains("--unit"))request.unit=options.at("--unit");
    if(options.contains("--rebuilt-root"))request.rebuilt_root=path(options.at("--rebuilt-root"));
    if(options.contains("--rebuilt-object"))request.rebuilt_object=path(options.at("--rebuilt-object"));
    if(options.contains("--library-root")){
        // The first root is searched first; each further --library-root is searched for an archive the ones before lack.
        std::istringstream roots(options.at("--library-root"));
        std::string root;
        for(bool first=true;std::getline(roots,root);first=false){
            if(first)request.library_root=path(root);
            else request.more_library_roots.push_back(path(root));
        }
    }
    request.row_limit=options.contains("--row-limit")?output.row_limit:0;
    const auto image=load_pe(path(options.at("--image")));const auto model=ProjectReadView::retain(ProjectRevision(snapshot));
    std::optional<std::string> key;std::filesystem::path cache_file;
    if(options.contains("--cache")){
        try{key=diff::project_report_cache_key(model,image,request,tool_identity());}
        catch(const ValidationError& e){std::cerr<<"Report cache unavailable: "<<e.what()<<'\n';}
        if(!key)std::cerr<<"These report inputs are not cached; comparing without the cache.\n";
        else{
            cache_file=path(options.at("--cache"))/path(*key+".json");
            if(const auto cached=read_cached_report(cache_file,*key)){
                std::cerr<<"Native report reused from the cache.\n";
                return print_report(*cached,output,options);
            }
        }
    }
    // A whole-report miss still reuses each unit whose own inputs are unchanged.
    if(key){request.unit_cache=path(options.at("--cache"))/"units";request.unit_cache_tool=tool_identity();}
    auto computed=diff::project_report(model,image,std::move(request));
    if(computed.reused_units)std::cerr<<"Unchanged units taken from the unit cache: "<<computed.reused_units<<'\n';
    const auto report=report_output(std::move(computed));
    if(key)write_cached_report(cache_file,*key,report);
    return print_report(report,output,options);
}
// Whether two files are the same takes no understanding of them, so a file that isn't a valid image still gets its answer.
std::optional<int> report_unparsable_files(const std::map<std::string, std::string>& options, const std::string& format,
                                           const std::string& required)
{
    const auto left = read_binary(path(options.at("--image"))), right = read_binary(path(options.at("--rebuilt-exe")));
    std::string problem;
    for (const auto* side : {&left, &right}) {
        try { (void)parse_pe(*side); }
        catch (const ValidationError& error) {
            problem = (side == &left ? "original: " : "rebuilt: ") + std::string(error.what());
            break;
        }
    }
    if (problem.empty()) return std::nullopt;
    std::uint64_t different = 0;
    std::optional<std::uint64_t> first;
    const auto shared = std::min(left.size(), right.size());
    for (std::size_t at = 0; at < shared; ++at)
        if (left[at] != right[at]) {
            ++different;
            if (!first) first = at;
        }
    if (!first && left.size() != right.size()) first = shared;
    const bool identical = !different && left.size() == right.size();
    nlohmann::json document{{"schema", "diffzilla.linked-diff"}, {"structural_report", {{"declined", true}, {"reason", problem}}},
        {"results", {{"raw_file", {{"identical", identical}, {"target_bytes", left.size()}, {"base_bytes", right.size()},
            {"different_bytes", different}, {"target_only_bytes", left.size() - shared}, {"base_only_bytes", right.size() - shared},
            {"first_difference", first ? nlohmann::json(*first) : nlohmann::json(nullptr)}}}}}};
    // The header fields still have their fixed places, so a refused file can still say which of them differ.
    const auto header = diff::compare_raw_headers(left, right, 8192);
    if (header) {
        auto rows = nlohmann::json::array();
        for (const auto& f : header->rows)
            rows.push_back({{"field", f.field}, {"width", f.width},
                            {"target", f.target ? nlohmann::json(diff::linked_hex(*f.target, f.width)) : nlohmann::json(nullptr)},
                            {"base", f.base ? nlohmann::json(diff::linked_hex(*f.base, f.width)) : nlohmann::json(nullptr)},
                            {"target_file_offset", f.target_offset ? nlohmann::json(*f.target_offset) : nlohmann::json(nullptr)},
                            {"base_file_offset", f.base_offset ? nlohmann::json(*f.base_offset) : nlohmann::json(nullptr)}});
        document["headers"] = {{"fields_examined", header->fields}, {"different_fields", header->differences},
                               {"rows_complete", header->rows.size() == header->differences}, {"rows", std::move(rows)}};
    }
    if (format == "json") std::cout << document.dump(2) << '\n';
    else {
        std::cout << (identical ? "Files are identical" : "Files differ");
        if (!identical) {
            std::cout << ": " << different << " of the " << shared << " bytes both have differ";
            if (left.size() != right.size()) std::cout << ", sizes " << left.size() << " against " << right.size();
            if (first) std::cout << ", first at offset " << *first;
        }
        std::cout << ".\nNo structural report: " << problem << '\n';
        if (header)
            for (const auto& f : header->rows)
                std::cout << "Header field " << f.field << ": "
                          << (f.target ? diff::linked_hex(*f.target, f.width) : std::string("absent")) << " against "
                          << (f.base ? diff::linked_hex(*f.base, f.width) : std::string("absent")) << '\n';
    }
    // Only a byte requirement is answered in full; anything else needed the structure.
    return required == "raw-file" && identical ? 0 : 1;
}

int run_linked_diff_cli(const ProjectSnapshot* snapshot, const std::map<std::string, std::string>& options)
{
    const auto output = output_options(options);
    if (output.row_limit > 8192)
        throw ValidationError("Linked comparison row limit must be 0..8192");
    const auto required = options.contains("--require") ? options.at("--require") : std::string{};
    if (options.contains("--require") && required != "raw-file" && required != "raw-image" && required != "masked-file")
        throw ValidationError("Linked requirement must be raw-file, raw-image or masked-file");
    if (!snapshot && options.contains("--image") && options.contains("--rebuilt-exe"))
        if (const auto code = report_unparsable_files(options, output.format, required)) return *code;
    DiffConfiguration configuration = snapshot ? snapshot->project().diff_configuration : DiffConfiguration{};
    const bool external = options.contains("--mask-file");
    if (external) {
        const auto captured = read_import_file(path(options.at("--mask-file")), 512 * 1024);
        std::string canonical;
        canonical.reserve(captured.size());
        for (std::size_t n = 0; n < captured.size(); ++n) {
            if (captured[n] == '\r' && n + 1 < captured.size() && captured[n + 1] == '\n')
                continue;
            canonical += captured[n];
        }
        configuration = parse_diff_configuration({{"diff/masks.csv", std::move(canonical)}});
    }
    diff::LinkedOptions request;
    // The list classifies every field, whatever the report's row limit.
    request.row_limit = output.format == "todo" ? 8192 : output.row_limit;
    request.rules = configuration.mask_rules();
    const auto rule_list = [](std::string_view value) {
        std::array<bool, diff_mask_rule_count> selected{};
        if (value == "none")
            return selected;
        if (value.empty() || value.size() > 4096)
            throw ValidationError("Invalid PE mask-rule list");
        while (!value.empty()) {
            const auto comma = value.find(',');
            const auto name = value.substr(0, comma);
            bool known = false;
            for (std::size_t i = 0; i < diff_mask_rule_count; ++i) {
                if (name != diff_mask_rule_name(static_cast<DiffMaskRule>(i)))
                    continue;
                if (selected[i])
                    throw ValidationError("Repeated PE mask rule");
                selected[i] = true;
                known = true;
            }
            if (!known)
                throw ValidationError("Unknown PE mask rule");
            if (comma == value.npos)
                break;
            value.remove_prefix(comma + 1);
            if (value.empty())
                throw ValidationError("Empty PE mask-rule list entry");
        }
        return selected;
    };
    if (options.contains("--mask-rules")) {
        request.rules.enabled = rule_list(options.at("--mask-rules"));
        request.rules.confirmed_large.fill(false);
    }
    if (options.contains("--confirm-large-rules"))
        request.rules.confirmed_large = rule_list(options.at("--confirm-large-rules"));
    validate_diff_mask_rules(request.rules);
    request.masks.assign(configuration.masks().begin(), configuration.masks().end());
    request.mask_policy = configuration.mask_policy();
    request.masks_enabled = output.masks;
    const auto original = diff::load_linked_image(path(options.at("--image")), request.limits);
    if (snapshot) {
        const auto& expected = snapshot->project().image;
        if (original.sha256() != expected.sha256 || original.image_base() != expected.image_base ||
            original.image_size() != expected.image_size)
            throw ValidationError("Linked comparison original image disagrees with the saved project");
    }
    std::optional<ProjectReadView> retained_model;
    if (snapshot)
        retained_model = ProjectReadView::retain(ProjectRevision(*snapshot));
    const bool resolve_symbols =
        retained_model && request.masks_enabled.value_or(request.mask_policy.enabled) &&
        std::ranges::any_of(request.masks, [](const auto& m) { return m.location == DiffMaskLocation::Symbol; });
    const bool collection_requested =
        !options.contains("--symbol") && (options.contains("--all") || options.contains("--unit") || output.format == "todo");
    diff::LinkedWorkbenchPaths selected_paths{path(options.at("--rebuilt-exe")), {}, {}};
    if (options.contains("--map"))
        selected_paths.map = path(options.at("--map"));
    if (options.contains("--link-inputs"))
        selected_paths.inputs = path(options.at("--link-inputs"));
    if (options.contains("--variant-exe")) {
        selected_paths.variant = path(options.at("--variant-exe"));
        selected_paths.variant_rules = request.rules;
    }
    if (options.contains("--resource-inputs"))
        selected_paths.resource_inputs = path(options.at("--resource-inputs"));
    diff::LinkedWorkbenchLimits capture_limits;
    capture_limits.image = request.limits;
    const auto captured = diff::capture_linked_workbench(original, selected_paths, capture_limits, nullptr,
                                                         resolve_symbols || collection_requested);
    const auto& target = captured.original();
    const auto& base = captured.image();
    const auto* map = captured.map();
    const auto* objects = captured.objects();
    std::optional<diff::LinkedProjectSource> shared_source;
    if (captured.project_source())
        shared_source = *captured.project_source();
    if (captured.comparison_overhead() >= request.limits.retained_bytes)
        throw ExportLimitError("Linked inputs exceed the memory limit for raw comparison" DIFFZILLA_SHARED_INPUT_LIMIT);
    request.limits.retained_bytes -= captured.comparison_overhead();
    std::optional<diff::LinkedImageReport> raw_report;
    if (!resolve_symbols)
        raw_report = diff::compare_linked_images(target, base, request);
    std::optional<diff::LinkedFileSymbolMasks> file_masks;
    if (resolve_symbols) {
        diff::LinkedFileSymbolMaskOptions capture;
        capture.configuration = configuration;
        capture.source = shared_source;
        if (options.contains("--type-pdb-map"))
            capture.type_servers = selected_unit_types(options);
        file_masks = diff::capture_linked_file_symbol_masks(*retained_model, target, base, std::move(capture));
        request.symbol_masks = file_masks->locations(*retained_model);
        // The retained build source is already admitted by captured above.
        const auto external_retained = file_masks->retained_bytes() - request.symbol_masks->retained_bytes();
        if (external_retained >= request.limits.retained_bytes)
            throw ExportLimitError("Linked mask sources exceed the raw comparison retention budget" DIFFZILLA_SHARED_INPUT_LIMIT);
        request.limits.retained_bytes -= external_retained;
        raw_report = diff::compare_linked_images(target, base, request);
    }
    const auto& report = raw_report.value();
    std::optional<diff::LinkedSymbolComparison> symbolic;
    if (options.contains("--symbol")) {
        if (!snapshot || !objects)
            throw ValidationError("Selected linked comparison requires a saved mapping and linked inputs");
        const auto& model = retained_model.value();
        symbolic = diff::compare_selected_linked_symbol(
            model, target, base, *objects, options.at("--link-input"), options.at("--symbol"),
            options.contains("--unit") ? std::string_view(options.at("--unit")) : std::string_view{},
            options.contains("--base-symbol") ? std::optional<std::string_view>{options.at("--base-symbol")}
                                              : std::nullopt,
            configuration, output.masks, output.row_limit, output.padding, &captured);
    }
    std::optional<diff::ProjectReport> collection;
    if (output.format == "todo" && options.contains("--symbol"))
        throw ValidationError("The todo format covers the whole image; leave out --symbol");
    if (!symbolic && (options.contains("--all") || options.contains("--unit") || (output.format == "todo" && snapshot && objects))) {
        if (!snapshot || !objects)
            throw ValidationError("Linked mapped collections require a saved mapping and linked inputs");
        diff::ProjectReportOptions aggregate;
        aggregate.linked_source = shared_source;
        aggregate.mask_configuration = configuration;
        if (options.contains("--type-pdb-map"))
            aggregate.type_servers = selected_unit_types(options);
        aggregate.discover_type_servers = options.contains("--discover-type-pdb");
        aggregate.masks = output.masks;
        aggregate.padding = output.padding;
        aggregate.show_padding = output.show_padding;
        aggregate.row_limit = options.contains("--row-limit") ? output.row_limit : 0;
        // A JSON report takes the collection's tree as it is, without writing and reading it back.
        aggregate.keep_document = output.format == "json";
        if (options.contains("--unit"))
            aggregate.unit = options.at("--unit");
        collection = diff::project_report(retained_model.value(), target, std::move(aggregate));
    }
    auto symbolic_score = symbolic && symbolic->available
                              ? (output.score == "code-only" ? diff::code_only_score(symbolic->result)
                                                             : diff::strict_score(symbolic->result))
                              : std::optional<double>{};
    if (collection) {
        const auto& totals = collection->effective_totals ? *collection->effective_totals : collection->totals;
        symbolic_score = output.score == "code-only" ? totals.code_only_percent : totals.strict_percent;
    }
    const bool symbolic_ready = symbolic ? symbolic->ready : collection ? collection->threshold_ready : false;
    const bool symbolic_passed =
        symbolic_ready && symbolic_score && (!output.threshold || *symbolic_score >= *output.threshold);
    const auto verdict = required == "raw-file"    ? report.raw_file.identical
                         : required == "raw-image" ? report.raw_image.identical
                                                   : report.masked_file.identical;
    const bool passed = verdict.value_or(false);
    std::string rendered;
    std::optional<nlohmann::json> streamed;
    if (output.format == "todo") {
        diff::LinkedTodoInput todo;
        todo.target = &target;
        todo.base = &base;
        todo.raw = &report;
        todo.objects = objects ? &*objects : nullptr;
        todo.map = map ? &*map : nullptr;
        todo.imports = &captured.imports();
        todo.resources = &captured.resources();
        if (collection) {
            auto symbols = diff::linked_todo_symbols(collection->json);
            todo.rows = std::move(symbols.rows);
            todo.code_percent = symbols.code_percent;
            todo.exact_percent = symbols.exact_percent;
            todo.functions = symbols.functions;
            todo.functions_at_100 = symbols.functions_at_100;
        }
        rendered = diff::linked_todo_text(diff::linked_todo(std::move(todo)));
        if (!required.empty())
            rendered += "Require " + required + ": " + (passed ? "pass\n" : "fail\n");
    } else if (output.format == "json") {
        auto document =
            diff::linked_report_json(report, map ? &*map : nullptr, objects ? &*objects : nullptr, &captured.imports(),
                                     &captured.resources(), &captured.resource_inputs());
        if (objects && !captured.manifest_sha256().empty())
            document["linked_objects"]["manifest_sha256"] = captured.manifest_sha256();
        if (file_masks) {
            if (sha256(file_masks->provenance_json()) != report.symbol_mask_source_identity)
                throw ValidationError("Whole-file mask provenance identity changed");
            document["masking"]["symbol_source"] = nlohmann::json::parse(file_masks->provenance_json());
        }
        if (symbolic) {
            auto selected = diff::linked_symbol_json(*symbolic, output.show_padding);
            selected["score_kind"] = output.score;
            selected["score"] = score_json(symbolic_score);
            document["results"]["symbolic"] = std::move(selected);
            document["capabilities"]["symbolic_selected_symbol"] = true;
        }
        if (collection) {
            auto grouped = collection->document ? std::move(*collection->document) : nlohmann::json::parse(collection->json);
            collection->document.reset();
            grouped["available"] = true;
            grouped["whole_image"] = false;
            grouped["analysis_scope"] = "mapped-definitions";
            grouped["score_kind"] = output.score;
            grouped["score"] = score_json(symbolic_score);
            grouped["gate_ready"] = symbolic_ready;
            document["results"]["symbolic"] = std::move(grouped);
            document["capabilities"]["symbolic_collection"] = true;
            document["capabilities"]["symbolic_whole_image"] = false;
        }
        document["project"] = snapshot ? nlohmann::json{{"id", snapshot->project().id},
                                                        {"project_digest", snapshot->project().digest},
                                                        {"mapping_digest", snapshot->project().mapping_digest}}
                                       : nlohmann::json(nullptr);
        document["masking"]["source"] = external ? "external-file" : snapshot ? "project" : "none";
        document["masking"]["configuration_digest"] = configuration.digest();
        document["masking"]["configuration_digest_contract"] = "sha256-framed-native-files-v1";
        document["masking"]["rule_source"] =
            options.contains("--mask-rules") || options.contains("--confirm-large-rules") ? "command-line"
            : external                                                                    ? "external-file-defaults"
            : snapshot                                                                    ? "project"
                                                                                          : "defaults";
        document["gate"] = {{"require", required.empty() ? nlohmann::json(nullptr) : nlohmann::json(required)},
                            {"passed", required.empty() ? nlohmann::json(nullptr) : nlohmann::json(passed)}};
        if (symbolic || collection) {
            document["gate"]["raw_passed"] = required.empty() ? nlohmann::json(nullptr) : nlohmann::json(passed);
            document["gate"]["symbolic"] = {
                {"score", output.score},
                {"fail_under", score_json(output.threshold)},
                {"ready", symbolic_ready},
                {"passed", output.threshold ? nlohmann::json(symbolic_passed) : nlohmann::json(nullptr)}};
            if (collection)
                document["gate"]["symbolic"]["scope"] = "mapped-definitions";
            document["gate"]["passed"] =
                required.empty() && !output.threshold
                    ? nlohmann::json(nullptr)
                    : nlohmann::json((required.empty() || passed) && (!output.threshold || symbolic_passed));
        }
        streamed = std::move(document);
    } else {
        const auto selected_text = symbolic     ? diff::linked_symbol_text(*symbolic, output.show_padding)
                                   : collection ? collection->text
                                                : std::string{};
        rendered = diff::linked_report_text(report, map ? &*map : nullptr, objects ? &*objects : nullptr, selected_text,
                                            &captured.imports(), &captured.resources(), &captured.resource_inputs());
        if (output.threshold)
            rendered += (collection ? "Require mapped-definition " : "Require selected ") + output.score +
                        " >= " + diff::format_percent(*output.threshold) +
                        "%: " + (symbolic_passed ? "pass\n" : "fail\n");
        if (!required.empty())
            rendered += "Require " + required + ": " + (passed ? "pass\n" : "fail\n");
    }
    // A JSON report goes out as it is written, so it is never held as text too; the file appears only when complete.
    std::optional<NewReport> file;
    if (options.contains("--report"))
        file.emplace(path(options.at("--report")));
    const auto deliver = [&](std::string_view bytes) {
        if (file) file->write(bytes);
        std::cout.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        if (!std::cout)
            throw ValidationError("Cannot write linked comparison report");
    };
    if (streamed)
        diff::report_json::stream(deliver, *streamed, 2, "\n");
    else
        deliver(rendered);
    if (file) file->publish();
    // Exit 3 when the comparison found something: the files differ after masks, or a selected symbol's score is short.
    const bool found = report.masked_file.identical != true
        || ((collection || (symbolic && !symbolic->function_part())) && (!symbolic_score || *symbolic_score < 100));
    // Exit 1 when a scope of the collection marked exact failed the exact check: the report is written, as above.
    if (collection && collection->unproven_exact_scopes) return 1;
    return (!required.empty() && !passed) || (output.threshold && !symbolic_passed) || found ? 3 : 0;
}
int run_image_diff_cli(const ProjectSnapshot& snapshot,const std::map<std::string,std::string>& options)
{
    const auto output=output_options(options);diff::ImageModeOptions request;
    request.masks = output.masks;
    if (output.padding) {
        auto preferences = snapshot.project().diff_configuration.preferences();
        preferences.padding = diff::padding_policy_name(*output.padding);
        request.preferences = preferences;
    }
    if (options.contains("--input-unit"))
        request.input_unit = options.at("--input-unit");
    if (options.contains("--archive-member"))
        request.archive_member = options.at("--archive-member");
    if (options.contains("--type-pdb-map"))
        request.type_servers = selected_unit_types(options);
    request.discover_type_servers = options.contains("--discover-type-pdb");
    if(options.contains("--rebuilt-root"))request.rebuilt_root=path(options.at("--rebuilt-root"));
    if(options.contains("--rebuilt-object"))request.rebuilt_object=path(options.at("--rebuilt-object"));
    request.locate=options.contains("--locate");
    request.input_cache_bytes = 0; // The CLI retains completed results in the store, never replay snapshots.
    const auto image=load_pe(path(options.at("--image")));const auto model=ProjectReadView::retain(ProjectRevision(snapshot));
    // A JSON report goes out as it is written, so it is never held whole; the file appears only when complete.
    std::optional<NewReport> file;
    if(options.contains("--report"))file.emplace(path(options.at("--report")));
    const auto deliver=[&](std::string_view bytes){
        if(file)file->write(bytes);
        std::cout.write(bytes.data(),static_cast<std::streamsize>(bytes.size()));
        if(!std::cout)throw ValidationError("Cannot write image report output");
    };
    std::optional<diff::ImageResultStore> store;
    if(options.contains("--cache") && options.contains("--name-proposals"))
        std::cerr << "--cache is ignored with --name-proposals.\n";
    if (options.contains("--cache") && !options.contains("--name-proposals")) {
        try {
        store.emplace(path(options.at("--cache")), diff::image_store_context(model, image, request, tool_identity()));
        if (const auto cached = store->load(true)) {
            const auto root = request.rebuilt_root.value_or(request.rebuilt_object ? request.rebuilt_object->parent_path() : std::filesystem::path{});
            const auto stale = diff::ImageResultStore::stale(*cached, root);
            const auto input_text = [](const std::filesystem::path& p) {
                const auto text = p.generic_u8string();
                return std::string(reinterpret_cast<const char*>(text.data()), text.size());
            };
            std::set<std::string> expected, found;
            for (const auto& stamp : cached->report.inventory) expected.insert(stamp.path);
            if (request.rebuilt_object) found.insert(input_text(request.rebuilt_object->filename()));
            else {
                for (const auto& entry : std::filesystem::recursive_directory_iterator(root)) {
                    if (!entry.is_regular_file()) continue;
                    auto extension = input_text(entry.path().extension());
                    std::ranges::transform(extension, extension.begin(), [](unsigned char c) { return char(std::tolower(c)); });
                    if (extension == ".obj" || extension == ".lib" || extension == ".a")
                        found.insert(input_text(std::filesystem::relative(entry.path(), root)));
                }
                // Configured absolute inputs outside the folder are already keyed by the mapping.
                for (const auto& name : expected)
                    if (path(name).is_absolute() || name.starts_with("../")) found.insert(name);
            }
            // A new process has no library listing yet. Walking the library paths costs far less than comparing again.
            const auto libraries=diff::configured_library_files(model,root,request,nullptr);
            for(const auto& [library_file,name]:libraries.files){(void)library_file;found.insert(name);}
            if (!cached->settings_changed && libraries.ready && libraries.problems.empty() && expected == found && std::ranges::none_of(stale, [](bool value) { return value; })) {
                std::cerr << "Image results reused from the cache.\n";
                deliver(output.format == "json" ? cached->report.json : cached->report.text);
                if (file) file->publish();
                return cached->report.unreadable ? 1 : cached->report.findings ? 3 : 0;
            }
        }
        request.previous_report = store->previous_report();
        std::cerr << "Image results cache missed; comparing objects.\n";
        } catch (const std::exception& error) {
            std::cerr << "Image results cache could not be opened: " << error.what() << '\n'; store.reset();
        }
        if (store) {
            request.dependency_proofs = true;
            request.detail_bytes = 32 * 1024 * 1024;
            request.input_ready = [&](const auto& update) {
                if (!store) return;
                try { store->put(update); }
                catch (const std::exception& error) {
                    std::cerr << "Image results could not be saved: " << error.what() << '\n'; store.reset();
                }
            };
        }
    }
    std::string stored_json;
    const bool cache_requested = store.has_value();
    bool collect_json = cache_requested;
    if (output.format == "json") request.json_sink = [&](std::string_view bytes) {
        deliver(bytes);
        if (collect_json) {
            try { stored_json.append(bytes); }
            catch (const std::exception& error) {
                std::cerr << "Image results could not be saved: " << error.what() << '\n';
                collect_json = false; store.reset(); std::string{}.swap(stored_json);
            }
        }
    };
    request.capture_name_proposals = options.contains("--name-proposals");
    auto report=diff::image_mode_report(model,image,std::move(request));
    if (options.contains("--name-proposals")) {
        const auto csv = diff::name_proposals_csv(report.name_proposals, image);
        std::ofstream names(path(options.at("--name-proposals")), std::ios::binary | std::ios::trunc);
        if (!names || !(names << csv)) throw ValidationError("Cannot write the names list. Choose another file.");
        for(const auto& reason:report.name_proposals.withheld)std::cerr<<"Names left alone: "<<reason<<'\n';
    }
    if (cache_requested && output.format == "json") report.json = std::move(stored_json);
    if (store) {
        try { store->finish(report); }
        catch (const std::exception& error) { std::cerr << "Image results could not be saved: " << error.what() << '\n'; }
    }
    if(output.format!="json")deliver(report.text);
    if(file)file->publish();
    return report.unreadable?1:report.findings?3:0;
}
// --range and --against-range take RVA+SIZE in place of a symbol.
diff::OriginalSelection original_selection(const std::map<std::string,std::string>& options, const char* symbol,
                                           const char* range)
{
    if (!options.contains(range)) return {options.at(symbol), std::nullopt};
    const auto parsed = diff::parse_original_range(options.at(range));
    if (!parsed) throw ValidationError("An address range is RVA+SIZE in hexadecimal, such as 0x1000+0x20");
    return {{}, parsed};
}
// Two definitions of the original image, such as repeated inline code or two
// template instantiations, or address ranges without a symbol. No rebuilt
// object, pair or mask is involved.
int run_original_pair_cli(const ProjectSnapshot& snapshot, const std::map<std::string,std::string>& options)
{
    const auto output = output_options(options,true);
    if (output.masks) throw ValidationError("Original-image pairs do not apply masks");
    if (output.data_scope != "auto") throw ValidationError("Original-image pairs compare allocations; omit --data-scope");
    const auto& project = snapshot.project();
    StableId module;
    if (options.contains("--module")) {
        const auto& selector = options.at("--module");
        for (const auto& value : project.modules) if (value.id == selector || value.name == selector) {
            if (!module.empty()) throw ValidationError("Ambiguous diff module"); module = value.id;
        }
        if (module.empty()) throw ValidationError("Unknown diff module");
    }
    const auto image = load_pe(path(options.at("--image")));
    const auto model = ProjectReadView::retain(ProjectRevision(snapshot));
    auto comparison_options = diff::configured_options(model.diff_configuration());
    comparison_options.toolchain = model.toolchain();
    comparison_options.row_limit = output.row_limit;
    if (output.padding) comparison_options.padding = *output.padding;
    const auto pair = diff::compare_original_pair(model,image,original_selection(options,"--symbol","--range"),
                                                  original_selection(options,"--against-symbol","--against-range"),
                                                  module,comparison_options);
    const auto& target = pair.target;
    const auto& base = pair.base;
    const auto& result = pair.result;
    const auto compiler_bytes = pair.compiler_bytes;
    auto context = nlohmann::json{{"source", "original-pair"},
                                  {"project_id", model.id()},
                                  {"project_digest", model.digest()},
                                  {"mapping_digest", model.mapping_digest()},
                                  {"byte_basis", compiler_bytes ? "compiler-preimage-v1" : "raw-image"},
                                  {"image_sha256", image.sha256()},
                                  {"base_symbol_id", base.native_symbol},
                                  {"target_va", target.address},
                                  {"target_rva", target.address - image.image_base()},
                                  {"base_va", base.address},
                                  {"base_rva", base.address - image.image_base()}};
    return print_diff(target,base,result,comparison_options,output,std::move(context),nullptr,model.toolchain());
}
// The unit a folder run of the objects folder gives this input, so both comparisons key its decisions alike. The
// objects folder is the configured one, else the project folder, where a unit's configured object is then read.
std::optional<diff::FolderInputUnit> folder_unit_of(const ProjectReadView& model, const std::filesystem::path& file,
                                                    const diff::RebuiltInput& input)
{
    const auto& configured = model.diff_configuration().rebuilt_root();
    const auto root = model.root() / std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(configured.data()), configured.size()));
    return diff::folder_input_unit(model, std::filesystem::absolute(root), std::filesystem::absolute(file),
                                   input.archive ? &*input.archive : nullptr, input.member);
}
// Saved pairs and masks kept under the object's own key, which apply no longer once the object has a unit.
nlohmann::json stranded_json(const diff::ObjectDecisions& decisions, std::string_view unit, std::string_view identity,
                             std::optional<std::string_view> member)
{
    auto out = nlohmann::json::array();
    if (!unit.empty())
        for (const auto& decision : decisions.stranded(identity, member))
            out.push_back({{"kind", decision.kind}, {"id", decision.id}, {"name", decision.name}});
    return out;
}
// A named symbol that no module owns, compared with your object by its exact
// linkage name. Nothing is written: the mapping changes only when a module is created.
int run_no_module_diff_cli(const ProjectReadView& model, const PeImage& image, const Listing& listing,
    const StableId& symbol_id, const std::map<std::string,std::string>& options, const OutputOptions& output,
    std::shared_ptr<const detail::NameOwnership> ownership)
{
    if (!options.contains("--rebuilt-object")) throw ValidationError("This symbol has no module yet; pass --rebuilt-object.");
    if (output.data_scope == "record") throw ValidationError("A symbol with no module is compared as one symbol; omit --data-scope");
    const auto index = detail::shared_named_index(model, image, nullptr, std::move(ownership));
    const auto object_path = path(options.at("--rebuilt-object"));
    // --symbol can be a stable ID; the linker index and import records know only the linkage name.
    std::string_view linkage = options.at("--symbol");
    for (const auto& symbol : model.symbols())
        if (symbol.id == symbol_id) { linkage = symbol.name; break; }
    const auto input = with_selected_type_pdb(capture_selected(object_path, options, linkage, model.toolchain()), options);
    const auto& object = input.object;
    // Image mode's rule: the object's unit keeps its decisions when it has one; else the object's own key does,
    // unless a unit or module already has that key as its ID.
    const auto identity = diff::object_identity(model, object_path);
    const auto member = input.archive ? std::optional<std::string_view>(input.archive->members()[*input.member].identity) : std::nullopt;
    const auto folder_unit = folder_unit_of(model, object_path, input);
    const auto unit = folder_unit ? folder_unit->id : StableId{};
    const diff::ObjectDecisions decisions(model);
    const auto object_key = unit.empty() ? decisions.key(identity, member) : std::nullopt;
    const std::string key = !unit.empty() ? std::string(unit) : object_key.value_or(std::string{});
    const auto limits = diff::ProjectCaptureLimits::batch();
    const auto original = diff::ownerless_symbol_input(model, image, listing, symbol_id, *index, limits);
    const auto selected = diff::select_base_pair_by_name(object, model, original->input, key,
        options.contains("--base-symbol") ? std::optional<std::string_view>{options.at("--base-symbol")} : std::nullopt,
        nullptr, object_key ? &index->ownership() : nullptr);
    auto pair = diff::no_module_inputs(model, image, listing, *index, symbol_id, object, selected.index, limits);
    auto& target = pair.original;
    auto& base = pair.yours;
    base.annotations.push_back("Pairing rule: " + std::string(diff::pairing_rule_label(selected.rule)));
    auto comparison_options = diff::configured_options(model.diff_configuration());
    comparison_options.toolchain = model.toolchain();
    comparison_options.row_limit = output.row_limit;
    if (output.padding) comparison_options.padding = *output.padding;
    const auto origin = input.archive ? diff::MaskInputOrigin::capture(object, *input.archive, *input.member)
                                      : diff::MaskInputOrigin::capture(object);
    // The folder run's anchors for this object, so a mask anchored to another name of the same bytes applies here too.
    auto anchors = diff::folder_input_mask_anchors(model, index->ownership(), object, unit,
                                                   folder_unit ? std::string_view(folder_unit->module_id) : std::string_view{},
                                                   unit.empty() ? object_key : std::optional<std::string>(unit), output.masks);
    if (std::ranges::none_of(anchors, [&](const diff::ImageMaskPair& pair) { return pair.target == symbol_id && pair.base_index == selected.index; }))
        anchors.push_back({symbol_id, selected.index});
    auto binding = diff::bind_image_masks(comparison_options, model, image, object, selected.index, target, base, origin,
                                          diff::ImageMaskContext{key, std::move(anchors), object_key.has_value()},
                                          output.masks);
    auto shown_options = comparison_options;
    if (output.data_scope == "allocation") shown_options.analyze_data_padding = false;
    const auto result = diff::compare(target, base, shown_options);
    binding.usefulness = diff::assess_project_masks(binding, result);
    auto context = nlohmann::json{{"source", "saved"},
                                  {"project_id", model.id()},
                                  {"project_digest", model.digest()},
                                  {"mapping_digest", model.mapping_digest()},
                                  {"byte_basis", "raw-image"},
                                  {"post_link_patch_version", 0},
                                  {"post_link_patch_set_sha256", nullptr},
                                  {"mapping_identity_version", 2},
                                  {"image_sha256", image.sha256()},
                                  {"base_sha256", object.sha256()},
                                  {"comparison_input_identity", object.comparison_identity()},
                                  {"base_type_evidence", type_evidence_json(object)},
                                  {"base_type_hint", nullptr},
                                  {"base_archive", archive_source_json(input)},
                                  {"unit_id", unit.empty() ? nlohmann::json(nullptr) : nlohmann::json(unit)},
                                  {"no_module", true},
                                  {"object_key", object_key ? nlohmann::json(*object_key) : nlohmann::json(nullptr)},
                                  {"extent", pair.extent},
                                  {"symbol_id", symbol_id},
                                  {"pairing_rule", std::string(diff::pairing_rule_label(selected.rule))},
                                  {"base_symbol_index", selected.index},
                                  {"base_section_offset", base.address},
                                  {"target_va", target.address},
                                  {"target_rva", target.address - image.image_base()},
                                  {"target_bytes", target.size},
                                  {"base_bytes", base.size}};
    context["original_capture_limits"]={{"initialized_bytes",diff::ProjectCaptureLimits::maximum_bytes},
        {"reference_fields",diff::ProjectCaptureLimits::maximum_fields}};
    context["data_scope"]="object";
    context["data_record_scope"]=nullptr;
    // Decisions kept under the object's key while it had no unit apply no longer; they are named, not moved.
    context["stranded_object_decisions"] = stranded_json(decisions, unit, identity, member);
    return print_diff(target,base,result,shown_options,output,std::move(context),&binding,model.toolchain());
}
// Several modules can have a symbol of one name, such as a static. The object to compare is the object of one of them.
struct ObjectModule {
    StableId id;
    bool by_ending = false; // Only the end of the object's path shows it.
};
ObjectModule module_of_object(const ProjectReadView& model, std::string_view name, const std::filesystem::path& object)
{
    std::set<StableId> modules;
    for (const auto& symbol : model.symbols()) {
        if (symbol.id == name) return {};
        if (symbol.name != name || !symbol.rva || symbol.contribution_id.empty()) continue;
        for (const auto& contribution : model.contributions())
            if (contribution.id == symbol.contribution_id) modules.insert(contribution.module_id);
    }
    if (modules.size() < 2) return {};
    const auto parts = [](const std::filesystem::path& file) {
        std::vector<std::string> out;
        for (const auto& part : file.lexically_normal()) {
            const auto text = part.generic_u8string();
            auto& lower = out.emplace_back(reinterpret_cast<const char*>(text.data()), text.size());
            for (auto& c : lower) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        }
        return out;
    };
    const auto given = parts(std::filesystem::absolute(object));
    // A configured path has to be the object's. A module without one counts if the object's path ends with its recorded
    // path, and the longest such path decides.
    ObjectModule found;
    std::size_t longest = 0;
    bool several = false;
    for (const auto& module : modules) {
        const auto configured = diff::configured_object_path(model, module);
        std::vector<std::string> recorded;
        std::error_code error;
        const bool same = configured && (parts(std::filesystem::absolute(*configured)) == given || std::filesystem::equivalent(*configured, object, error));
        if (configured && !same) continue;
        if (!same) {
            const auto object_path = resolve_comparison_unit(model, module).object_path;
            recorded = parts(path(object_path));
            if (object_path.empty() || recorded.size() > given.size() || !std::equal(recorded.rbegin(), recorded.rend(), given.rbegin())) continue;
        } else recorded.assign(given.size() + 1, {});
        if (recorded.size() < longest) continue;
        several = recorded.size() == longest;
        longest = recorded.size();
        found = {module, !same};
    }
    return several ? ObjectModule{} : found;
}
int compare_saved_symbol(const ProjectSnapshot& snapshot, const std::map<std::string,std::string>& options)
{
    const auto output = output_options(options,true);
    const auto& project = snapshot.project();
    if (options.contains("--unit") && options.at("--unit").empty()) throw ValidationError("Comparison-unit selector is empty");
    StableId module;
    if (options.contains("--module")) {
        const auto& selector = options.at("--module");
        for (const auto& value : project.modules) if (value.id == selector || value.name == selector) {
            if (!module.empty()) throw ValidationError("Ambiguous diff module"); module = value.id;
        }
        if (module.empty()) throw ValidationError("Unknown diff module");
    }
    const auto image = load_pe(path(options.at("--image")));
    const auto model = ProjectReadView::retain(ProjectRevision(snapshot)); Listing listing(model,&image);
    std::string module_note;
    if (module.empty() && !options.contains("--unit") && options.contains("--rebuilt-object")) {
        const auto chosen = module_of_object(model, options.at("--symbol"), path(options.at("--rebuilt-object")));
        module = chosen.id;
        if (chosen.by_ending) {
            const auto name = std::ranges::find(project.modules, module, &Module::id)->name;
            module_note = "Several modules have this name. Module " + name + " was chosen, because the object's path ends with "
                + resolve_comparison_unit(model, module).object_path + ". Use --module to choose another.";
        }
    }
    if (module.empty() && !options.contains("--unit")) {
        // Decided once: the named index a comparison with no module builds keeps it.
        auto ownership = std::make_shared<const detail::NameOwnership>(model);
        if (const auto ownerless = diff::ownerless_selection(model, options.at("--symbol"), nullptr, ownership.get()))
            return run_no_module_diff_cli(model, image, listing, *ownerless, options, output, std::move(ownership));
    }
    diff::ProjectByteCache compiler_cache;
    auto target = diff::project_symbol_input(model,image,listing,options.at("--symbol"),module,nullptr,false,
        options.contains("--unit") ? std::string_view(options.at("--unit")) : std::string_view{}, diff::ProjectCaptureLimits::batch(),
        nullptr,nullptr,nullptr,&compiler_cache);
    const auto compiler_bytes=compiler_cache.patches();
    const auto unit = diff::symbol_unit(model,target);
    const auto object_path = options.contains("--rebuilt-object") ? std::optional{path(options.at("--rebuilt-object"))}
        : diff::configured_object_path(model,unit);
    if (!object_path) throw ValidationError("Specify --rebuilt-object or configure this unit's rebuilt path in diff.toml");
    auto input = with_selected_type_pdb(capture_selected(*object_path, options, target.name, model.toolchain()), options);
    if(!options.contains("--type-pdb"))
        if(const auto file=diff::configured_type_pdb_path(model,unit))
            input=diff::capture_rebuilt_type_server(std::move(input),*file);
    const auto& object=input.object;
    const auto selected = diff::select_base_pair(object,model,target,
        options.contains("--base-symbol") ? std::optional<std::string_view>{options.at("--base-symbol")} : std::nullopt);
    auto base = diff::read_paired_rebuilt_symbol(object,selected.index,target); diff::annotate_generated_symbol(base,model.toolchain()); diff::resolve_reference_addresses(base,model,nullptr,diff::reference_unit(model,target));
    if (!module_note.empty()) base.annotations.push_back(module_note);
    base.annotations.push_back("Pairing rule: " + std::string(diff::pairing_rule_label(selected.rule)));
    if(!options.contains("--base-symbol") && diff::paired_by_links(target.name,diff::function_symbol(model,target.native_symbol)?SymbolKind::Function:SymbolKind::Data))
        base.annotations.push_back("Paired by the number alone, which says nothing about which definition this is. An object report pairs it by what refers to it. Use --base-symbol to choose one.");
    diff::trim_fill(target,base,diff::function_symbol(model,target.native_symbol),model.toolchain());
    diff::match_unnamed_data(target,base,object,image,model.toolchain());
    diff::match_repeated_bases(target,base,object,selected.index,&image,model.toolchain());
    // A type-build hint labels the result; base.debug_type stays the rebuilt object's own.
    nlohmann::json type_hint=nullptr;
    if(options.contains("--type-object")) {
        std::string note;
        type_hint=type_object_hint(path(options.at("--type-object")),object.symbols()[selected.index].name,note);
        base.annotations.push_back(std::move(note));
    }
    auto comparison_options = diff::configured_options(model.diff_configuration());
    comparison_options.toolchain = model.toolchain();
    comparison_options.row_limit = output.row_limit;
    if(output.padding)comparison_options.padding=*output.padding;
    auto binding=diff::bind_project_masks(comparison_options,model,&image,object,selected.index,target,base,output.masks,
        nullptr,input.archive?&*input.archive:nullptr,input.member);
    if (auto labels = diff::code_label_inputs(model, object, selected.index, target, base, nullptr, comparison_options)) {
        target = std::move(labels->original);
        base = std::move(labels->rebuilt);
    }
    const auto pair_scopes=diff::DataRecordPair::capture(target,base,model.toolchain());
    if(output.data_scope=="record" && (!pair_scopes || !pair_scopes->record_view_available()))
        throw ValidationError("The logical object view needs a record boundary or type information from your object");
    std::optional<diff::DataRecordComparison> scoped;
    std::optional<diff::Result> ordinary;
    std::optional<diff::SymbolInput> record_target,record_base;
    const diff::SymbolInput* shown_target=&target;const diff::SymbolInput* shown_base=&base;
    auto shown_options=comparison_options;
    std::string selected_scope=output.data_scope=="allocation"?"allocation":"object";
    bool record_selected=false;
    if(pair_scopes) {
        scoped.emplace(diff::compare_data_record_pair(*pair_scopes,comparison_options));
        record_selected=output.data_scope!="allocation" && pair_scopes->record_view_available();
        if(record_selected) {
            record_target=pair_scopes->target().record_input();record_base=pair_scopes->base().record_input();
            shown_target=&*record_target;shown_base=&*record_base;selected_scope="record";
            shown_options=diff::slice_comparison_options(comparison_options,{0,shown_target->size},{0,shown_base->size});
        } else {selected_scope="allocation";shown_options.analyze_data_padding=false;}
    } else {
        if(output.data_scope=="allocation")shown_options.analyze_data_padding=false;
        ordinary=diff::compare(target,base,shown_options);
    }
    const auto& result=scoped?(record_selected?scoped->record:scoped->allocation):*ordinary;
    binding.usefulness=diff::assess_project_masks(binding,scoped?scoped->allocation:result);
    auto context = nlohmann::json{{"source", "saved"},
                                  {"project_id", model.id()},
                                  {"project_digest", model.digest()},
                                  {"mapping_digest", model.mapping_digest()},
                                  {"byte_basis", compiler_bytes ? "compiler-preimage-v1" : "raw-image"},
                                  {"post_link_patch_version", compiler_bytes ? 1 : 0},
                                  {"post_link_patch_set_sha256", compiler_bytes ? nlohmann::json(compiler_bytes->sha256()) : nlohmann::json(nullptr)},
                                  {"mapping_identity_version", 2},
                                  {"image_sha256", image.sha256()},
                                  {"base_sha256", object.sha256()},
                                  {"comparison_input_identity", object.comparison_identity()},
                                  {"base_type_evidence", type_evidence_json(object)},
                                  {"base_type_hint", type_hint},
                                  {"base_archive", archive_source_json(input)},
                                  {"unit_id", unit},
                                  {"pairing_rule", std::string(diff::pairing_rule_label(selected.rule))},
                                  {"base_symbol_index", selected.index},
                                  {"base_section_offset", base.address},
                                  {"target_va", target.address},
                                  {"target_rva", target.address - image.image_base()},
                                  {"target_bytes", target.size},
                                  {"base_bytes", base.size}};
    context["target_bytes"]=shown_target->size;context["base_bytes"]=shown_base->size;
    context["original_capture_limits"]={{"initialized_bytes",diff::ProjectCaptureLimits::maximum_bytes},
        {"reference_fields",diff::ProjectCaptureLimits::maximum_fields}};
    diff::ReplicaIndex replicas(model,image,&listing);
    const auto discovery=replicas.inspect(target,&object);
    if(discovery.status==diff::ReplicaSearchStatus::AllocationLimit)throw std::bad_alloc{};
    context["replica_discovery"]=diff::replica_discovery_json(discovery);
    context["data_scope"]=selected_scope;
    context["data_record_scope"]=scoped?diff::data_record_comparison_json(*scoped,selected_scope):nlohmann::json(nullptr);
    // Decisions kept under this object's own key before it had a unit apply no longer, whichever name is compared.
    {
        const auto member = input.archive ? std::optional<std::string_view>(input.archive->members()[*input.member].identity) : std::nullopt;
        auto stranded = stranded_json(diff::ObjectDecisions(model), unit,
                                      diff::object_identity(model, *object_path), member);
        if (!stranded.empty()) context["stranded_object_decisions"] = std::move(stranded);
    }
    return print_diff(*shown_target,*shown_base,result,shown_options,output,std::move(context),&binding,model.toolchain());
}
int run_diff_cli(const ProjectSnapshot& snapshot, const std::map<std::string,std::string>& options)
{
    if (options.contains("--against-symbol") || options.contains("--against-range")) return run_original_pair_cli(snapshot,options);
    try { return compare_saved_symbol(snapshot, options); }
    catch (const diff::ImportRecordSelected& selected) { return print_import_record(selected, options, "saved"); }
}
int run_package_report_cli(const std::filesystem::path& directory,const std::map<std::string,std::string>& options){
    const auto output=output_options(options);diff::ProjectReportOptions request;
    if(options.contains("--type-pdb-map"))request.type_servers=selected_unit_types(options);
    std::optional<DiffConfiguration> masks;
    // Standalone CSV accepts Windows newlines. Canonical project admission
    // stays byte-strict; the reported configuration digest covers LF bytes.
    const auto standalone=[&](const char* option){
        const auto captured=read_import_file(path(options.at(option)),512*1024);
        std::string canonical;canonical.reserve(captured.size());
        for(std::size_t i=0;i<captured.size();++i) {
            if(captured[i]=='\r' && i+1<captured.size() && captured[i+1]=='\n')continue;
            canonical+=captured[i];
        }
        return canonical;
    };
    std::map<std::string,std::string> files;
    if(options.contains("--mask-file"))files.emplace("diff/masks.csv",standalone("--mask-file"));
    // Marks in the diff/own.csv columns: the package carries none of the project's.
    if(options.contains("--own-file"))files.emplace("diff/own.csv",standalone("--own-file"));
    if(!files.empty())masks = parse_diff_configuration(files);
    if(output.masks && !options.contains("--mask-file"))throw ValidationError("Package comparisons do not accept project mask overrides without --mask-file");
    request.masks=output.masks;
    request.padding=output.padding;request.show_padding=output.show_padding;
    if(options.contains("--unit"))request.unit=options.at("--unit");
    if(options.contains("--rebuilt-root"))request.rebuilt_root=path(options.at("--rebuilt-root"));
    if(options.contains("--rebuilt-object"))request.rebuilt_object=path(options.at("--rebuilt-object"));
    request.row_limit=options.contains("--row-limit")?output.row_limit:0;
    const auto package=diff::load_package(directory);std::optional<PeImage> image;
    if(options.contains("--image"))image=load_pe(path(options.at("--image")));
    const auto report=diff::package_report(package,std::move(request),image?&*image:nullptr,nullptr,masks?&*masks:nullptr);
    if(options.contains("--report")){
        // Package admission is closed. Adding a report inside it would make
        // the captured input invalid on the next load.
        const auto destination=checked_import_path(path(options.at("--report")));
        for(auto parent=destination.parent_path();;parent=parent.parent_path()){
            if(std::filesystem::equivalent(parent,directory))throw ValidationError("Report destination must be outside the input package");
            if(parent==parent.root_path())break;
        }
    }
    return print_report(report,output,options);
}
int compare_package_symbol(const std::filesystem::path& directory, const std::map<std::string,std::string>& options);
int run_package_diff_cli(const std::filesystem::path& directory, const std::map<std::string,std::string>& options)
{
    try { return compare_package_symbol(directory, options); }
    catch (const diff::ImportRecordSelected& selected) { return print_import_record(selected, options, "package"); }
}
int compare_package_symbol(const std::filesystem::path& directory, const std::map<std::string,std::string>& options)
{
    const auto output = output_options(options,true);
    if(output.masks)throw ValidationError("Package comparisons do not accept project mask overrides");
    if (options.contains("--module")) throw ValidationError("Package comparisons use --unit, not --module");
    const auto package = diff::load_package(directory);
    const auto& selected = package.select(options.at("--unit"),options.at("--symbol"));
    if (diff::detail_package::PackageAccess::hidden(package, selected))
        throw ValidationError("replicated-copy-omitted: " + selected.id + " is omitted from unit " + selected.unit +
                              " by the replicated policy in the package");
    auto target = package.input(selected);
    const auto& compiler = package.identity().compiler;
    const auto input = with_selected_type_pdb(capture_selected(path(options.at("--rebuilt-object")), options, target.name, compiler), options);
    const auto& object=input.object;
    const auto pair = package.select_base_pair(selected,object,
        options.contains("--base-symbol") ? std::optional<std::string_view>{options.at("--base-symbol")} : std::nullopt);
    auto base = package.read_base(selected,object,pair.index);
    base.annotations.push_back("Pairing rule: " + std::string(diff::pairing_rule_label(pair.rule)));
    std::optional<PeImage> image;
    if (options.contains("--image")) {
        image = load_pe(path(options.at("--image")));
        if (image->sha256() != package.identity().image_sha256 || image->image_base() != package.identity().image_base)
            throw ValidationError("Image does not match the package's original image identity");
        const auto rva = static_cast<std::uint32_t>(target.address - image->image_base());
        if (std::uint64_t(rva) + target.size > image->image_size()) throw ValidationError("Package target extent exceeds original image");
        if (!package.identity().post_link_patches && target.storage != diff::Storage::Bss &&
            image->read(Rva{rva},static_cast<std::size_t>(target.size)) != target.bytes)
            throw ValidationError("Package target bytes disagree with the original image");
        if (!package.identity().post_link_patches) diff::capture_real_literal_values(target,*image);
    }
    const bool image_verified = image.has_value();
    package.apply_compiler_rules(selected,target,base,object,pair.index,image?&*image:nullptr);
    diff::CompareOptions comparison_options;
    comparison_options.toolchain = compiler;
    comparison_options.analyze_data_padding=output.data_scope!="allocation";
    comparison_options.row_limit = output.row_limit;
    if(output.padding)comparison_options.padding=*output.padding;
    const auto scopes=diff::DataRecordPair::capture(target,base,compiler);
    if(output.data_scope=="record"&&(!scopes||!scopes->record_view_available()))
        throw ValidationError("The package has no record boundary for a separate logical object view");
    std::optional<diff::DataRecordComparison> scoped;
    std::optional<diff::Result> ordinary;
    std::optional<diff::SymbolInput> logical_target,logical_base;
    const diff::SymbolInput* shown_target=&target;const diff::SymbolInput* shown_base=&base;
    std::string scope=output.data_scope=="allocation"?"allocation":"object";
    if(scopes){
        scoped.emplace(diff::compare_data_record_pair(*scopes,comparison_options));
        if(output.data_scope!="allocation"&&scopes->record_view_available()){
            logical_target=scopes->target().record_input();logical_base=scopes->base().record_input();
            shown_target=&*logical_target;shown_base=&*logical_base;scope="record";
            comparison_options=diff::slice_comparison_options(comparison_options,{0,shown_target->size},{0,shown_base->size});
        }else scope="allocation";
    }else ordinary=diff::compare(target,base,comparison_options);
    const auto& result=scoped?(scope=="record"?scoped->record:scoped->allocation):*ordinary;
    const auto& identity = package.identity();
    return print_diff(*shown_target, *shown_base, result, comparison_options, output,
                      {{"source", "package"},
                       {"data_scope", scope},
                       {"data_record_scope", scoped?diff::data_record_comparison_json(*scoped,scope):nlohmann::json(nullptr)},
                       {"export_id", identity.export_id},
                       {"project_id", identity.project_id},
                       {"project_digest", nullptr},
                       {"mapping_digest", identity.mapping_digest},
                       {"mapping_identity_version", 2},
                       {"image_sha256", identity.image_sha256},
                       {"image_verified", image_verified},
                       {"target_bytes_verified", image_verified && !identity.post_link_patches && target.storage != diff::Storage::Bss},
                       {"byte_basis", identity.post_link_patches ? "compiler-preimage-v1" : "raw-image"},
                       {"post_link_patch_set_sha256", identity.post_link_patch_set_sha256},
                       {"package_format", std::string(package_format_name)},
                       {"package_revision", identity.revision},
                       {"weak_externals", identity.weak_externals},
                       {"replicated_definitions", identity.replicated_definitions},
                       {"package_object_sha256", package.object(selected.unit).sha256()},
                       {"pairing_rule", std::string(diff::pairing_rule_label(pair.rule))},
                       {"package_symbol_id", selected.id},
                       {"export_mode", identity.mode},
                       {"base_sha256", object.sha256()},
                       {"comparison_input_identity", object.comparison_identity()},
                       {"base_type_evidence", type_evidence_json(object)},
                       {"base_archive", archive_source_json(input)},
                       {"unit_id", selected.unit}}, nullptr, compiler);
}
} // namespace diffzilla::detail
