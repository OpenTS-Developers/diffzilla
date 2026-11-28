// A program with one case of each outcome, for test_registration_workflow.py to run.
#include "test_case.hpp"

#include <fstream>

using diffzilla::test::need;

#ifndef SAMPLE_NOTHING_REGISTERED
TEST_CASE(passes) { need(true, "Passing check"); }
TEST_CASE(fails_with_a_known_reason) { need(false, "The known reason"); }
TEST_CASE(fails_for_another_reason) { need(false, "Another reason"); }
TEST_CASE(checks_nothing) {}
TEST_CASE(waives_its_checks) { diffzilla::test::no_checks_expected("Its proof is the process exit code"); }
TEST_CASE(skips) { diffzilla::test::skip("Needs something this machine lacks"); }
TEST_CASE(checks_twice)
{
    need(true, "First check");
    need(true, "Second check");
}
#ifndef SAMPLE_CASE_REMOVED
TEST_CASE(passes_until_removed) { need(true, "Passing check"); }
#endif
#endif

int main(int argc, char** argv)
{
#ifdef SAMPLE_BAD_LIST
    if (argc == 2 && std::string_view(argv[1]) == "--list") return 9;
#endif
    // A program's own modes stay ahead of the helper.
    if (argc == 3 && std::string_view(argv[1]) == "--marker") {
        std::ofstream(argv[2]) << "own mode\n";
        return 0;
    }
    return diffzilla::test::run(argc, argv);
}
