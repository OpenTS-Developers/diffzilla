# Tests for the Qt editor. See cmake/DiffzillaTests.cmake.
find_package(Qt6 6.11.2 EXACT REQUIRED COMPONENTS Test)
diffzilla_add_qt_test(gui_theme)
diffzilla_add_qt_test(gui_resource_export)
diffzilla_add_qt_test(gui_resource_inputs)
diffzilla_add_qt_test(gui_linked_diff JSON)
diffzilla_add_qt_test(gui_coverage_strip)
diffzilla_add_qt_test(gui_image_diff JSON)
diffzilla_add_qt_test(gui_pdb TIMEOUT 180)
diffzilla_add_qt_test(gui_reference_intent)
diffzilla_add_qt_test(gui_weak_declaration TIMEOUT 240)
diffzilla_add_qt_test(gui_ordinary_repair TIMEOUT 240)
diffzilla_add_qt_test(gui_weak_removal TIMEOUT 240)
diffzilla_add_qt_test(gui_unit_weak)
diffzilla_add_qt_test(gui_archive TIMEOUT 180)
diffzilla_add_qt_test(gui_mask_editor)
diffzilla_add_qt_test(gui_diff JSON TIMEOUT 180 CONFIGURATIONS Release)
diffzilla_add_qt_test(gui_project_context)
diffzilla_add_test_program(diffzilla_gui_fold_tests AUTOMOC LIBS diffzilla_gui Qt6::Test)
diffzilla_add_qt_test(gui_session TIMEOUT 240)
diffzilla_add_qt_test(gui_settings)
diffzilla_add_test_program(diffzilla_gui_widget_tests AUTOMOC LIBS diffzilla_gui Qt6::Test)
diffzilla_add_qt_test(gui_presentation TIMEOUT 240)
diffzilla_add_qt_test(gui_scroll TIMEOUT 240)
diffzilla_add_qt_test(gui_reference JSON TIMEOUT 240)
diffzilla_add_qt_test(gui_reference_session TIMEOUT 240)

diffzilla_add_qt_test(gui_type_build LIBS diffzilla_type_build)
diffzilla_add_test_program(diffzilla_gui_capture EXCLUDE_FROM_ALL AUTOMOC SOURCES tests/gui_capture_tool.cpp
    LIBS diffzilla_gui Qt6::Test JSON)
diffzilla_add_test_program(diffzilla_gui_project_timing EXCLUDE_FROM_ALL AUTOMOC SOURCES tests/gui_project_timing_tool.cpp
    LIBS diffzilla_gui Qt6::Test JSON)
diffzilla_segment_heap(diffzilla_gui_project_timing)
diffzilla_add_test(gui_diff_latency LIBS diffzilla_gui JSON TIMEOUT 180 RUN_SERIAL LABELS timing GUI ONE_ENTRY)
diffzilla_add_test_entry(gui_archive_latency COMMAND diffzilla_gui_diff_latency_tests --archive TIMEOUT 180
    RUN_SERIAL LABELS timing GUI)
diffzilla_add_test(gui_image_latency LIBS diffzilla_gui JSON TIMEOUT 180 RUN_SERIAL LABELS timing GUI ONE_ENTRY)
diffzilla_add_workflow(source_classification_gui_workflow tests/source_classification_gui_workflow.py TIMEOUT 180
    GUI ARGS --native-test "$<TARGET_FILE:diffzilla_comparison_storage_tests>" --cli "$<TARGET_FILE:diffzilla>"
    --gui-test "$<TARGET_FILE:diffzilla_gui_diff_tests>")
# Independent functional cases share this process. Per-step deadlines
# and the dedicated GUI latency gate remain unchanged.
# Intercept the native boundary in session tests while executing its real
# body. The normal project archive member is not needed by this binary.
add_library(diffzilla_gui_operation_probe OBJECT src/revision_editor.cpp)
target_link_libraries(diffzilla_gui_operation_probe PRIVATE diffzilla_model_read)
target_compile_definitions(diffzilla_gui_operation_probe PRIVATE DIFFZILLA_REVISION_EDITOR_PROBE=1)
diffzilla_warnings(diffzilla_gui_operation_probe)
target_sources(diffzilla_gui_session_tests PRIVATE tests/gui_operation_probe.cpp
    $<TARGET_OBJECTS:diffzilla_gui_operation_probe>)
set(diffzilla_gui_icon_arguments)
if(WIN32)
    set(diffzilla_gui_icon_arguments --exe "$<TARGET_FILE:diffzilla-gui>")
endif()
diffzilla_add_workflow(gui_icon_resources tests/icon_resources_tests.py ARGS ${diffzilla_gui_icon_arguments})
diffzilla_add_workflow(folded_gui_workflow tests/fold_gui_workflow.py GUI ARGS
    --native "$<TARGET_FILE:diffzilla_fold_tests>" --driver "$<TARGET_FILE:diffzilla_gui_fold_tests>")

diffzilla_add_test_program(diffzilla_gui_synthetic_tests AUTOMOC LIBS diffzilla_gui Qt6::Test)
diffzilla_add_test(symbol_names LIBS diffzilla_symbol_names TIMEOUT 240 GUI)
diffzilla_add_test(listing_model LIBS diffzilla_gui Qt6::Test TIMEOUT 240 GUI)
diffzilla_add_test(image_locations LIBS diffzilla_gui Qt6::Test TIMEOUT 240 GUI)
diffzilla_add_workflow(gui_workflow tests/gui_workflow.py TIMEOUT 240 GUI ARGS
    --driver "$<TARGET_FILE:diffzilla_gui_widget_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(gui_synthetic_workflow tests/gui_synthetic_workflow.py TIMEOUT 240 GUI ARGS
    --driver "$<TARGET_FILE:diffzilla_gui_synthetic_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_test_entry(gui_smoke COMMAND diffzilla-gui --smoke-test TIMEOUT 240 GUI)

diffzilla_add_qt_test(gui_action_inventory JSON SOURCES tests/gui_action_inventory_tests.cpp tests/gui_reachability.cpp
    DEFINES DIFFZILLA_COMPARE_BASELINE="${CMAKE_CURRENT_SOURCE_DIR}/tests/data/compare-actions.txt")
diffzilla_add_qt_test(gui_output_read_counts JSON SOURCES tests/gui_output_read_count_tests.cpp
    DEFINES DIFFZILLA_OUTPUT_READ_BASELINE="${CMAKE_CURRENT_SOURCE_DIR}/tests/data/output-reads-today.txt")

diffzilla_add_qt_test(gui_hosted_pages JSON DEFINES DIFFZILLA_HOSTED_RENAMES="${CMAKE_CURRENT_SOURCE_DIR}/tests/data/hosted-renames.json")
diffzilla_add_qt_test(gui_numbered_pairing JSON)
diffzilla_add_qt_test(gui_function_diff_view)
diffzilla_add_qt_test(gui_compare_host)
diffzilla_add_qt_test(gui_workspace JSON)
diffzilla_add_qt_test(gui_failed_build JSON TIMEOUT 240)
diffzilla_add_qt_test(gui_workspace_revision JSON SOURCES tests/gui_workspace_revision_tests.cpp tests/gui_reachability.cpp)

add_dependencies(diffzilla_gui_workspace_tests diffzilla_gui_capture)
