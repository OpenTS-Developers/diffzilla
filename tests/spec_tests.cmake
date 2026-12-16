# Spec tests: written from docs/model, driving the real diffzilla executable. See tests/spec_harness.hpp.
diffzilla_add_test(spec_b TARGET diffzilla_spec_b_tests SOURCES tests/spec_b_tests.cpp LIBS diffzilla_project JSON
    TIMEOUT 300 LABELS spec ARGS -- --cli "$<TARGET_FILE:diffzilla>")
add_dependencies(diffzilla_spec_b_tests diffzilla)
diffzilla_add_test(spec_a TARGET diffzilla_spec_a_tests SOURCES tests/spec_a_tests.cpp LIBS diffzilla_project JSON
    TIMEOUT 600 LABELS spec ARGS -- --cli "$<TARGET_FILE:diffzilla>")
add_dependencies(diffzilla_spec_a_tests diffzilla)
diffzilla_add_test(spec_c TARGET diffzilla_spec_c_tests SOURCES tests/spec_c_tests.cpp LIBS diffzilla_project JSON
    TIMEOUT 600 LABELS spec ARGS -- --cli "$<TARGET_FILE:diffzilla>")
add_dependencies(diffzilla_spec_c_tests diffzilla)
diffzilla_add_test(spec_d TARGET diffzilla_spec_d_tests SOURCES tests/spec_d_tests.cpp LIBS diffzilla_project JSON
    TIMEOUT 600 LABELS spec ARGS -- --cli "$<TARGET_FILE:diffzilla>")
add_dependencies(diffzilla_spec_d_tests diffzilla)
diffzilla_add_test(spec_d_policy TARGET diffzilla_spec_d_policy_tests SOURCES tests/spec_d_policy_tests.cpp LIBS diffzilla_project diffzilla_diff_report_project INCLUDES src JSON
    TIMEOUT 600 LABELS spec ARGS -- --cli "$<TARGET_FILE:diffzilla>")
add_dependencies(diffzilla_spec_d_policy_tests diffzilla)
