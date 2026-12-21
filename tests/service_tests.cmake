# Tests for the native mapping service and the optional MCP protocol. See cmake/DiffzillaTests.cmake.
diffzilla_add_workflow(fold_compiler_service_workflow tests/fold_compiler_service_workflow.py ARGS
    --driver "$<TARGET_FILE:diffzilla_post_link_export_tests>" --service "$<TARGET_FILE:diffzilla-service>")
diffzilla_add_workflow(data_view_compiler_service_workflow tests/data_view_compiler_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_data_view_compiler_tests>" --service "$<TARGET_FILE:diffzilla-service>")
diffzilla_add_workflow(native_weak_service_workflow tests/native_weak_service_workflow.py ARGS
    --driver "$<TARGET_FILE:diffzilla_native_weak_tests>" --service "$<TARGET_FILE:diffzilla-service>")
diffzilla_add_workflow(diff_service_workflow tests/diff_service_workflow.py ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_project_tests>" --service "$<TARGET_FILE:diffzilla-service>")
diffzilla_add_workflow(comparison_storage_workflow tests/comparison_storage_workflow.py TIMEOUT 180 ARGS
    --native-test "$<TARGET_FILE:diffzilla_comparison_storage_tests>" --cli "$<TARGET_FILE:diffzilla>"
    --service "$<TARGET_FILE:diffzilla-service>")
diffzilla_add_workflow(storage_compiler_preview_workflow tests/storage_compiler_preview_workflow.py TIMEOUT 180
    ARGS --independent --native-test "$<TARGET_FILE:diffzilla_comparison_storage_tests>"
    --service "$<TARGET_FILE:diffzilla-service>" --service-driver "$<TARGET_FILE:diffzilla_service_tests>")
diffzilla_add_workflow(source_classification_compiler_workflow tests/source_classification_compiler_workflow.py TIMEOUT 180
    ARGS --native-test "$<TARGET_FILE:diffzilla_comparison_storage_tests>" --independent
    --service "$<TARGET_FILE:diffzilla-service>" --service-driver "$<TARGET_FILE:diffzilla_service_tests>"
    --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(source_classification_workflow tests/source_classification_workflow.py ISOLATED
    TIMEOUT 180 ARGS --native-test "$<TARGET_FILE:diffzilla_comparison_storage_tests>"
    --cli "$<TARGET_FILE:diffzilla>" --service "$<TARGET_FILE:diffzilla-service>")
diffzilla_add_workflow(source_classification_completion tests/source_classification_workflow.py ISOLATED
    TIMEOUT 180 ARGS --completion-only --native-test "$<TARGET_FILE:diffzilla_comparison_storage_tests>"
    --cli "$<TARGET_FILE:diffzilla>" --service "$<TARGET_FILE:diffzilla-service>")
diffzilla_add_workflow(diff_replicated_adoption_service_workflow tests/diff_replicated_adoption_workflow.py TIMEOUT 300
    ARGS --driver "$<TARGET_FILE:diffzilla_diff_replicated_adoption_tests>" --cli "$<TARGET_FILE:diffzilla>"
    --service "$<TARGET_FILE:diffzilla-service>")

diffzilla_add_test(service_read SOURCES tests/service_read_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_service TIMEOUT 180)
# Model D, D22: an agent proposes replicated groups; only a person reviews them.
diffzilla_add_test(service_replicated SOURCES tests/service_replicated_tests.cpp LIBS diffzilla_service INCLUDES src JSON
    TIMEOUT 180)
# The unoptimized service suite includes 440 history edits and
# large-model serialization. This is a test-process deadline;
# all native operation, staging and proof limits stay enforced.
diffzilla_add_test(service LIBS diffzilla_service INCLUDES src JSON TIMEOUT "$<IF:$<CONFIG:Debug>,600,240>"
    ONE_ENTRY)
diffzilla_add_test(service_jobs LIBS diffzilla_service INCLUDES src JSON TIMEOUT 240)
diffzilla_add_test(rpc_codec LIBS diffzilla_service INCLUDES src JSON TIMEOUT 240)
# Opt-in modes of the service driver, each a focused proof transaction.
diffzilla_add_test_entry(service_reuse-boundaries COMMAND diffzilla_service_tests --reuse-boundaries
    TIMEOUT "$<IF:$<CONFIG:Debug>,600,240>")
diffzilla_add_test_entry(service_ordinary-reproof-tests COMMAND diffzilla_service_tests --ordinary-reproof-tests
    TIMEOUT "$<IF:$<CONFIG:Debug>,600,240>")
diffzilla_add_test_entry(service_ordinary-reproof-scale-tests COMMAND diffzilla_service_tests
    --ordinary-reproof-scale-tests TIMEOUT "$<IF:$<CONFIG:Debug>,600,240>" LABELS scale)
diffzilla_add_test_entry(service_mixed-reproof-tests COMMAND diffzilla_service_tests --mixed-reproof-tests
    TIMEOUT "$<IF:$<CONFIG:Debug>,600,240>")
diffzilla_add_test_entry(service_reproof-tests COMMAND diffzilla_service_tests --reproof-tests
    TIMEOUT "$<IF:$<CONFIG:Debug>,600,240>" LABELS scale)
diffzilla_add_test_entry(service_staging-tests COMMAND diffzilla_service_tests --staging-tests
    TIMEOUT "$<IF:$<CONFIG:Debug>,600,240>")
diffzilla_add_workflow(service_rpc_workflow tests/service_rpc_workflow.py TIMEOUT 300 ARGS
    --service "$<TARGET_FILE:diffzilla-service>" --cli "$<TARGET_FILE:diffzilla>"
    --work-dir "${CMAKE_CURRENT_BINARY_DIR}/service-proof/$<CONFIG>")
diffzilla_add_workflow(service_jobs_workflow tests/service_jobs_workflow.py TIMEOUT 300 ARGS
    --service "$<TARGET_FILE:diffzilla-service>"
    --work-dir "${CMAKE_CURRENT_BINARY_DIR}/jobs-proof/$<CONFIG>")
if(DIFFZILLA_TEST_MCP)
    if(NOT DIFFZILLA_MCP_PYTHON OR NOT EXISTS "${DIFFZILLA_MCP_PYTHON}")
        message(FATAL_ERROR "Set DIFFZILLA_MCP_PYTHON to an interpreter with mcp==2.2.0 installed")
    endif()
    execute_process(
        COMMAND "${DIFFZILLA_MCP_PYTHON}" -c "import importlib.metadata, sys; assert sys.version_info >= (3, 11); assert importlib.metadata.version('mcp') == '2.2.0'"
        RESULT_VARIABLE diffzilla_mcp_sdk_status
        OUTPUT_QUIET ERROR_QUIET)
    if(NOT diffzilla_mcp_sdk_status EQUAL 0)
        message(FATAL_ERROR "MCP tests require Python 3.11+ and the pinned mcp==2.2.0 SDK; configure never installs packages")
    endif()
    diffzilla_add_workflow(comparison_storage_mcp tests/comparison_storage_mcp.py PYTHON "${DIFFZILLA_MCP_PYTHON}"
        ARGS --backend "$<TARGET_FILE:diffzilla-service>"
        --native-test "$<TARGET_FILE:diffzilla_comparison_storage_tests>")
    diffzilla_add_workflow(mcp_image_scope_summary tests/mcp_image_scope_summary.py PYTHON "${DIFFZILLA_MCP_PYTHON}")
    diffzilla_add_workflow(mcp_workflow tests/mcp_workflow.py PYTHON "${DIFFZILLA_MCP_PYTHON}" TIMEOUT 420 ARGS
        --backend "$<TARGET_FILE:diffzilla-service>" --cli "$<TARGET_FILE:diffzilla>"
        --work-dir "${CMAKE_CURRENT_BINARY_DIR}/mcp-proof/$<CONFIG>")
    diffzilla_add_workflow(mcp_names_list_workflow tests/mcp_workflow.py PYTHON "${DIFFZILLA_MCP_PYTHON}" TIMEOUT 180 ARGS
        --backend "$<TARGET_FILE:diffzilla-service>" --cli "$<TARGET_FILE:diffzilla>"
        --work-dir "${CMAKE_CURRENT_BINARY_DIR}/mcp-names-proof/$<CONFIG>" --names-only)
    diffzilla_add_workflow(fold_mcp_workflow tests/fold_mcp_workflow.py PYTHON "${DIFFZILLA_MCP_PYTHON}" TIMEOUT 420
        ARGS --backend "$<TARGET_FILE:diffzilla-service>" --native "$<TARGET_FILE:diffzilla_fold_tests>"
        --work-dir "${CMAKE_CURRENT_BINARY_DIR}/fold-mcp-proof/$<CONFIG>")

    diffzilla_add_workflow(mcp_connect_workflow tests/mcp_connect_workflow.py PYTHON "${DIFFZILLA_MCP_PYTHON}" TIMEOUT 300
        ARGS --backend "$<TARGET_FILE:diffzilla-service>")
    diffzilla_add_workflow(mcp_synthetic_workflow tests/mcp_synthetic_workflow.py PYTHON "${DIFFZILLA_MCP_PYTHON}"
        TIMEOUT 420 ARGS --backend "$<TARGET_FILE:diffzilla-service>" --cli "$<TARGET_FILE:diffzilla>"
        --work-dir "${CMAKE_CURRENT_BINARY_DIR}/synthetic-mcp-proof/$<CONFIG>")
endif()


diffzilla_add_test(convert_relocations LIBS diffzilla_service INCLUDES src TIMEOUT 120)
diffzilla_add_workflow(convert_relocations_workflow tests/convert_relocations_workflow.py TIMEOUT 120 ARGS
    --cli "$<TARGET_FILE:diffzilla>" --work-dir "${CMAKE_CURRENT_BINARY_DIR}/conversion-proof/$<CONFIG>")

diffzilla_add_test_entry(service_legacy-journal-tests COMMAND diffzilla_service_tests --legacy-journal-tests TIMEOUT 240)
diffzilla_add_test_entry(service_operation-ids-tests COMMAND diffzilla_service_tests --operation-ids-tests TIMEOUT 240)
diffzilla_add_test_entry(service_alias-tests COMMAND diffzilla_service_tests --alias-tests TIMEOUT 240)
diffzilla_add_test_entry(service_common-tests COMMAND diffzilla_service_tests --common-tests TIMEOUT 240)

diffzilla_add_test_entry(service_create_module COMMAND diffzilla_service_tests --create-module-tests TIMEOUT 240)
diffzilla_add_test_entry(service_settings_object_path_guards COMMAND diffzilla_service_tests --settings-object-path-guards TIMEOUT 240)
diffzilla_add_test_entry(service_settings_library_path_guards COMMAND diffzilla_service_tests --settings-library-path-guards TIMEOUT 240)
diffzilla_add_test_entry(service_create_module_scale COMMAND diffzilla_service_tests --create-module-scale TIMEOUT 900 RUN_SERIAL LABELS timing)
diffzilla_add_test_entry(service_create_module_invalid_ticks COMMAND diffzilla_service_tests --create-module-invalid-ticks)
diffzilla_add_test_entry(service_create_module_fallthrough_ticks COMMAND diffzilla_service_tests --create-module-fallthrough-ticks)
diffzilla_add_test_entry(service_create_module_new_score_drop COMMAND diffzilla_service_tests --create-module-new-score-drop)
diffzilla_add_test_entry(service_create_module_static_left_out_is_newly_lower COMMAND diffzilla_service_tests --create-module-static-left-out-is-newly-lower)
diffzilla_add_test_entry(service_create_module_numbers_and_proofs COMMAND diffzilla_service_tests --create-module-numbers-and-proofs)
diffzilla_add_test_entry(service_create_module_mixed_ticks COMMAND diffzilla_service_tests --create-module-mixed-ticks)
diffzilla_add_test_entry(service_create_module_reuses_comparison COMMAND diffzilla_service_tests --create-module-reuses-comparison)
if(DIFFZILLA_TEST_MCP)
    diffzilla_add_workflow(mcp_create_module_workflow tests/mcp_workflow.py PYTHON "${DIFFZILLA_MCP_PYTHON}" TIMEOUT 180 ARGS
        --backend "$<TARGET_FILE:diffzilla-service>" --cli "$<TARGET_FILE:diffzilla>"
        --work-dir "${CMAKE_CURRENT_BINARY_DIR}/mcp-create-module-proof/$<CONFIG>" --create-modules-only)
endif()

diffzilla_add_workflow(diff_name_proposals_rpc_workflow tests/diff_name_proposals_workflow.py ARGS --exe "$<TARGET_FILE:diffzilla>" --driver "$<TARGET_FILE:diffzilla_diff_name_proposals_tests>" --service "$<TARGET_FILE:diffzilla-service>")

diffzilla_add_test(service_move_symbol_owner LIBS diffzilla_service INCLUDES src tests JSON)
diffzilla_add_workflow(create_module_move_rpc_workflow tests/create_module_move_workflow.py ARGS
    --kind rpc --driver "$<TARGET_FILE:diffzilla_create_module_move_tests>" --service "$<TARGET_FILE:diffzilla-service>")
if(DIFFZILLA_TEST_MCP)
    diffzilla_add_workflow(create_module_move_mcp_contract tests/create_module_move_workflow.py PYTHON "${DIFFZILLA_MCP_PYTHON}" ARGS
        --kind schema --driver "$<TARGET_FILE:diffzilla_create_module_move_tests>")
endif()

diffzilla_add_workflow(diff_batch21_fix1_move_workflow tests/diff_batch21_fix1_move_workflow.py ARGS --driver "$<TARGET_FILE:diffzilla_diff_batch21_fix1_tests>" --cli "$<TARGET_FILE:diffzilla>" --service "$<TARGET_FILE:diffzilla-service>")
