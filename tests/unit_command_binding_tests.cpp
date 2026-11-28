#include "../src/process_environment.hpp"
#include "../src/unit_command_binding.hpp"
#include <chrono>
#include <fstream>
#include <iostream>
#include <random>
#include "test_case.hpp"
namespace
{
using namespace diffzilla;
using namespace diffzilla::build;
namespace fs = std::filesystem;
using ::diffzilla::test::require;
template <class F> void refuses(F action)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        action();
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error("Invalid unit binding was accepted");
}
CommandProposal command(const fs::path& root, const fs::path& self)
{
    CommandSpecification spec;
    spec.project_root = root / "project";
    spec.process.executable = self;
    spec.process.working_directory = root / "source";
    spec.process.arguments = {"--must-not-run", "/O2", "/Fo../objects/unit.obj", "/Fdgame.pdb", "/Fpbuild/game.pch"};
    detail::ProcessEnvironment policy;
    policy.inherit = false;
    policy.variables = {{fs::path("UNIT_BINDING_TEST").native(), fs::path("chosen value").native()}};
    detail::ProcessEnvironment frozen;
    const auto failed = detail::freeze_process_environment(policy, frozen);
    require(!failed, "Cannot freeze synthetic environment");
    spec.process.environment = frozen;
    return propose_command(spec);
}
DiffConfiguration config(std::string object = "unit.obj", std::string extra = {})
{
    return parse_diff_configuration(
        {{"diff.toml", "schema_version=1\nsource_root='../source'\nrebuilt_root='../objects'\n" + extra +
                           "[units.u]\nsource_path='unit.cpp'\nobject_path='" + object + "'\n"}});
}
void run(const fs::path& root, const fs::path& self)
{
    for (const auto* folder : {"project", "source", "objects", "alternate"})
        fs::create_directory(root / folder);
    std::ofstream(root / "source/unit.cpp") << "synthetic input, never compiled";
    auto cfg = config();
    SharedBuildUnit unit{"u", "ignored.obj", "ignored.cpp"};
    auto proposal = command(root, self);
    const auto key = proposal.configuration_key();
    auto binding = bind_unit_command(cfg, root / "project", unit, proposal);
    require(binding.paths().unit.id == "u" && binding.paths().unit.source == root / "source/unit.cpp" &&
                binding.paths().unit.object == root / "objects/unit.obj" &&
                binding.command_fingerprint() == proposal.fingerprint() && binding.fingerprint().size() == 64,
            "Binding lost its unit, command or resolved paths");
    validate_unit_command_binding(binding, cfg, root / "project", unit, proposal);
    require(proposal.configuration_key() == key && proposal.specification().process.arguments[3] == "/Fdgame.pdb" &&
                proposal.specification().process.arguments[4] == "/Fpbuild/game.pch",
            "Binding rewrote real compiler options");
    LocalCommandApprovals approvals;
    require(!approvals.approved(proposal, nullptr), "Binding created execution authority");
    auto first = approvals.approve(proposal, "unit-u");
    auto second = approvals.approve(proposal, "unit-v");
    approvals.invalidate(proposal, "unit-u");
    require(!approvals.approved(proposal, &first) && approvals.approved(proposal, &second),
            "Changing one unit retired another unit's command approval");
    refuses([&] { (void)approvals.approve(proposal, std::string(4097, 'x')); });
    for (unsigned i = 0; i < 256; ++i) {
        auto transient = approvals.approve(proposal, "transient-" + std::to_string(i));
        require(approvals.approved(proposal, &transient), "Unused unit grants exhausted the live approval budget");
    }
    auto bytes = binding.encoded();
    auto restored = restore_unit_command_binding(bytes, proposal);
    require(restored.encoded() == bytes && restored.fingerprint() == binding.fingerprint(),
            "Local unit binding roundtrip changed identity");
    for (std::size_t n = 0; n < bytes.size(); ++n)
        refuses([&] { (void)restore_unit_command_binding(std::string_view(bytes).substr(0, n), proposal); });
    refuses([&] { (void)restore_unit_command_binding(bytes + "tail", proposal); });
    std::mt19937 rng(0x123bca);
    for (unsigned i = 0; i < 200; ++i) {
        auto bad = bytes;
        bad[rng() % bad.size()] ^= 1;
        refuses([&] { (void)restore_unit_command_binding(bad, proposal); });
    }
    auto changed = proposal.specification();
    changed.process.arguments[1] = "/Od";
    const auto other = propose_command(changed);
    refuses([&] { (void)restore_unit_command_binding(bytes, other); });
    refuses([&] { validate_unit_command_binding(binding, cfg, root / "project", unit, other); });
    changed = proposal.specification();
    changed.process.environment.variables.push_back({fs::path("EXTRA").native(), fs::path("changed").native()});
    refuses([&] { (void)restore_unit_command_binding(bytes, propose_command(changed)); });
    changed = proposal.specification();
    changed.process.environment = {};
    refuses([&] { (void)bind_unit_command(cfg, root / "project", unit, propose_command(changed)); });
    refuses([&] { (void)bind_unit_command({}, root / "project", unit, proposal); });
    refuses([&] { (void)bind_unit_command(cfg, root / "alternate", unit, proposal); });
    refuses([&] { validate_unit_command_binding(binding, config("other.obj"), root / "project", unit, proposal); });
    auto unrelated = config("unit.obj", "padding='report'\n[criteria]\naddend=false\n");
    require(unit_command_input_key(cfg, unit) == unit_command_input_key(unrelated, unit),
            "Unrelated display/criteria edits changed unit identity");
    require(unit_command_input_key(cfg, unit) ==
                unit_command_input_key(cfg, {"u", "different-default.obj", "different-default.cpp"}),
            "Overridden mapping defaults affected a reviewed unit command");
    validate_unit_command_binding(binding, unrelated, root / "project", unit, proposal);
    NativeTaskControl control;
    const auto original = bytes;
    control.progress = [&](const auto&) { bytes.clear(); };
    require(restore_unit_command_binding(bytes, proposal, &control).encoded() == original && bytes.empty(),
            "Restore input was not owned before callbacks");
    control.progress = [&](const auto&) { cfg = {}; };
    const auto captured = bind_unit_command(cfg, root / "project", unit, proposal, &control);
    require(captured.fingerprint() == binding.fingerprint() && cfg.empty(),
            "Binding read mutable caller configuration after a callback");
    cfg = config();
    std::stop_source stop;
    control.stop_token = stop.get_token();
    control.progress = [&](const auto& progress) {
        if (progress.completed == 1)
            stop.request_stop();
    };
    bool cancelled = false;
    try {
        (void)bind_unit_command(cfg, root / "project", unit, proposal, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    require(cancelled, "Unit binding ignored cancellation");
    const auto alias = root / "work-link";
    std::error_code error;
    fs::create_directory_symlink(root / "source", alias, error);
    if (!error) {
        changed = proposal.specification();
        changed.process.working_directory = alias;
        const auto linked = propose_command(changed);
        const auto old = bind_unit_command(cfg, root / "project", unit, linked);
        fs::remove(alias);
        fs::create_directory_symlink(root / "alternate", alias);
        refuses([&] { validate_unit_command_binding(old, cfg, root / "project", unit, linked); });
        fs::remove(alias);
    }
    fs::rename(root / "source", root / "gone-source");
    fs::rename(root / "project", root / "gone-project");
    const auto detached = restore_unit_command_binding(original, proposal);
    require(detached.fingerprint() == binding.fingerprint() && !fs::exists(root / "source") &&
                !fs::exists(root / "project"),
            "Restoring a binding depended on or recreated original paths");
    require(!fs::exists(root / "objects/unit.obj"), "Binding created a compiler output");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"run", [argv] { ::diffzilla::test::TempDir root; run(fs::canonical(root.path()), fs::canonical(fs::path(argv[0]))); }},
    });
}
