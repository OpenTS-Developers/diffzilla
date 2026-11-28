#include "diffzilla/service.hpp"
#include "../src/rpc_codec.hpp"
#include "../src/switch_storage_budget.hpp"
#include <chrono>
#include <fstream>
#include <iostream>

// Explicit private-project experiment. Commits require --commit; the request
// must fence the exact input digest. Images are read only as data.
namespace {
using namespace diffzilla;
using rpc::Json;
using Clock = std::chrono::steady_clock;
double elapsed(Clock::time_point start) { return std::chrono::duration<double>(Clock::now()-start).count(); }
Json commit_json(const CommitResult& result) {
    return {{"status",static_cast<int>(result.status)},{"committed",result.status==OperationStatus::Committed},
        {"operation_id",result.operation_id},{"before_digest",result.before_digest},{"after_digest",result.after_digest},
        {"receipt_id",result.receipt_id},{"message",result.message}};
}
}
int main(int argc,char** argv) {
    try {
        if(argc!=4 && argc!=5) throw ValidationError("Usage: diffzilla_proof_benchmark PRIVATE_PROJECT IMAGE REQUEST [--commit]");
        const bool publish=argc==5 && std::string_view(argv[4])=="--commit";
        if(argc==5 && !publish) throw ValidationError("Unknown benchmark argument");
        const auto root=std::filesystem::absolute(argv[1]), image=std::filesystem::absolute(argv[2]);
        Json request; std::ifstream input(argv[3]); input>>request;
        const auto started=Clock::now();
        const auto emit=[&](Json value) { value["process_elapsed_s"]=elapsed(started); std::cout<<value.dump()<<'\n'<<std::flush; };
        auto measure=[&](std::string_view operation,auto callback) {
            const auto start=Clock::now();
            detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& p) {
                emit({{"operation",operation},{"event","proof"},{"elapsed_s",elapsed(start)},{"phase",p.phase},
                    {"staging_peak",p.staging_peak},{"steps",p.steps},{"owner_steps",p.owner_steps},{"staging",p.staging},{"retained",p.retained},
                    {"hits",p.hits},{"misses",p.misses},{"upgrades",p.upgrades},{"before_reused",p.before_reused},
                    {"post_reused",p.post_reused},{"key_builds",p.key_builds}});
            });
            try { auto result=callback();emit({{"operation",operation},{"event","complete"},{"wall_s",elapsed(start)}});return result; }
            catch(const std::exception& e) {emit({{"operation",operation},{"event","refused"},{"wall_s",elapsed(start)},{"error",e.what()}});throw;}
        };
        MappingService service({{root.parent_path()},{image.parent_path()},{root.parent_path()}},{},[&](ServicePoint point) {
            emit({{"event","service_checkpoint"},{"point",static_cast<int>(point)}});
        });
        auto opened=measure("open",[&] {return service.open_project(root,image);});
        if(opened.snapshot.digest!=request.at("expected_input_digest").get<std::string>())throw ValidationError("Benchmark input digest differs");
        auto draft=measure("begin",[&] {return service.begin_draft(opened.snapshot.handle);});
        auto saved=service.get_saved_snapshot(opened.snapshot.handle);
        std::size_t auxiliary=0;for(const auto& table:saved.project().extra_tables)auxiliary+=table.rows.size();
        emit({{"event","fixture"},{"digest",opened.snapshot.digest},{"model_bytes",project_model_bytes(saved.project())},
            {"auxiliary_rows",auxiliary},{"contributions",saved.project().contributions.size()},{"symbols",saved.project().symbols.size()},{"references",saved.project().references.size()}});
        const auto roots=rpc::decode_switch_storage_reproof_roots(request.at("roots"));
        const auto operations=rpc::decode_operation_batch(request.at("prerequisite_operations"),saved.project().image);
        const auto groups=request.value("groups",std::size_t{1});
        if(groups!=1 && groups!=operations.size())throw ValidationError("Benchmark groups must be one or one per prerequisite");
        std::string expected;
        for(std::size_t group=0;group<groups;++group) {
            const auto prerequisites=groups==1?operations:std::vector<Operation>{operations.at(group)};
            auto proof=measure("preview",[&] {return service.preview_switch_storage_reproof(draft.handle,draft.generation,roots,prerequisites);});
            emit({{"event","preview_result"},{"group",group},{"result",rpc::encode(proof)}});
            if(!proof.ready)throw ValidationError("Benchmark proof refused");
            expected=proof.candidate_digest;
            auto adoption=prerequisites;
            for(const auto& update:proof.updates)adoption.emplace_back(MetadataOperation{MetadataKind::Evidence,update.evidence_id,EditMode::Update,{{"detail",update.detail}}});
            draft=measure("apply",[&] {return service.apply(draft.handle,draft.generation,adoption,"Private proof benchmark").draft;});
        }
        const auto preview=measure("serialize",[&] {return service.preview(draft.handle,draft.generation,"Private proof benchmark");});
        if(preview.changes.after_digest()!=expected)throw ValidationError("Adoption differs from preview");
        if(publish) {
            const auto result=measure("commit",[&] {return service.commit(opened.handle,{draft.handle,draft.generation,"proof-benchmark","Private proof benchmark"});});
            emit({{"event","commit_result"},{"result",commit_json(result)}});
            if(result.status!=OperationStatus::Committed || result.after_digest!=expected)throw ValidationError("Benchmark publication did not commit the exact candidate");
            emit({{"event","operation_status"},{"result",commit_json(service.operation_status(opened.handle,"proof-benchmark"))}});
        } else service.discard(draft.handle,draft.generation);
        emit({{"event","success"},{"candidate_digest",expected}});return 0;
    } catch(const std::exception& error) {std::cerr<<error.what()<<'\n';return 1;}
}
