# Tests for the libraries, the CLI and the proof workflows. See cmake/DiffzillaTests.cmake.
find_package(Threads REQUIRED)
diffzilla_add_test(diff_thunks TARGET diffzilla_diff_thunk_tests LIBS diffzilla_diff TIMEOUT 60)
diffzilla_add_test(diff_link_file_masks LIBS diffzilla_diff TIMEOUT 90)
diffzilla_add_test(diff_link_masks LIBS diffzilla_diff_report_project INCLUDES src JSON)
diffzilla_add_test(diff_link_project LIBS diffzilla_diff_report_project INCLUDES src JSON)
diffzilla_add_test(diff_link_symbol LIBS diffzilla_diff_project INCLUDES src TIMEOUT 60)
diffzilla_add_test(diff_link_objects LIBS diffzilla_diff INCLUDES src JSON TIMEOUT 60)
diffzilla_add_test(diff_link_map LIBS diffzilla_diff_report_project INCLUDES src JSON TIMEOUT 60)
diffzilla_add_test(diff_linked_paths TARGET diffzilla_diff_linked_path_tests LIBS diffzilla_diff_report_project
    INCLUDES src TIMEOUT 60)
diffzilla_add_test(diff_unit_type_snapshot LIBS diffzilla_diff_report_project INCLUDES src JSON TIMEOUT 60)
diffzilla_add_test(diff_linked_workbench LIBS diffzilla_diff_report_project INCLUDES src JSON TIMEOUT 90)
diffzilla_add_fault_test(diff_resource_workbench LIBS diffzilla_diff_report_project INCLUDES src JSON)
diffzilla_add_fault_test(import_name LIBS diffzilla_diff_project)
diffzilla_add_test(import_names LIBS diffzilla_diff_project TIMEOUT 60)
diffzilla_add_test(names_list LIBS diffzilla_query INCLUDES src TIMEOUT 180)
diffzilla_add_test(pe_import_mapping LIBS diffzilla_image TIMEOUT 90)
diffzilla_add_test(diff_pe_imports LIBS diffzilla_diff TIMEOUT 90)
diffzilla_add_fault_test(pe_resources LIBS diffzilla_diff)
diffzilla_add_test_program(diffzilla_pe_resources_probe_tests EXCLUDE_FROM_ALL LIBS diffzilla_diff)
diffzilla_add_test(resource_inputs_capture LIBS diffzilla_diff_report_project INCLUDES src JSON TIMEOUT 90)
diffzilla_add_test(resource_inputs LIBS diffzilla_diff TIMEOUT 90)
diffzilla_add_test_program(diffzilla_resource_file_probe_tests LIBS diffzilla_diff)
diffzilla_add_test(resource_output LIBS diffzilla_image TIMEOUT 90)
diffzilla_add_fault_test(post_link LIBS diffzilla_image)
diffzilla_add_fault_test(post_link_mapping LIBS diffzilla_project)
diffzilla_add_test(post_link_reference LIBS diffzilla_project TIMEOUT 90)
diffzilla_add_fault_test(fold_compiler LIBS diffzilla_project)
diffzilla_add_fault_test(data_view_compiler SOURCES tests/data_view_compiler_tests.cpp
    LIBS diffzilla_diff_project diffzilla_diff_package JSON)
diffzilla_add_test(data_view_compiler SOURCES tests/data_view_compiler_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_diff_project diffzilla_diff_package INCLUDES tools JSON TIMEOUT 90)
diffzilla_add_test(fold_compiler_bytes SOURCES tests/fold_compiler_bytes_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_diff_project diffzilla_diff_package INCLUDES tools JSON TIMEOUT 90 ONE_ENTRY)
diffzilla_add_test(diff_project_bytes SOURCES tests/diff_project_bytes_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_diff_project INCLUDES tools TIMEOUT 90 ONE_ENTRY)
diffzilla_add_test(post_link_sparse_edit LIBS diffzilla_project TIMEOUT 90)
diffzilla_add_test(post_link_export LIBS diffzilla_project diffzilla_diff_package TIMEOUT 90)
diffzilla_add_test(post_link_mapping LIBS diffzilla_diff_project TIMEOUT 90)
diffzilla_add_test(post_link LIBS diffzilla_image)
diffzilla_add_test(resource_extraction LIBS diffzilla_image TIMEOUT 90)
diffzilla_add_test_program(diffzilla_resource_extraction_probe_tests LIBS diffzilla_image)
diffzilla_add_fault_test(resource_extraction LIBS diffzilla_image)
diffzilla_add_test_program(diffzilla_resource_output_probe_tests LIBS diffzilla_image)
diffzilla_add_fault_test(resource_output LIBS diffzilla_image)
diffzilla_add_test(resource_file LIBS diffzilla_diff TIMEOUT 90)
diffzilla_add_test(pe_resources LIBS diffzilla_diff TIMEOUT 90)
diffzilla_add_test(pe_bound_imports TARGET diffzilla_pe_bound_import_tests LIBS diffzilla_diff TIMEOUT 90)
diffzilla_add_fault_test(diff_pe_imports LIBS diffzilla_diff)
if(MSVC AND DIFFZILLA_FAULT_TESTS)
    target_compile_definitions(diffzilla_diff_pe_imports_failure_tests PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_options(diffzilla_diff_pe_imports_failure_tests PRIVATE "$<$<CONFIG:Release>:/Zi>")
    target_link_options(diffzilla_diff_pe_imports_failure_tests PRIVATE "$<$<CONFIG:Release>:/DEBUG:FULL>")
endif()
diffzilla_add_test(diff_pe_rules LIBS diffzilla_diff TIMEOUT 90)
diffzilla_add_test(diff_link_layout LIBS diffzilla_diff TIMEOUT 60)
diffzilla_add_test(diff_linked LIBS diffzilla_diff diffzilla_project TIMEOUT 60)
diffzilla_add_test(diff_unified LIBS diffzilla_diff ONE_ENTRY)
diffzilla_add_fault_test(diff_linked LIBS diffzilla_diff_report_project INCLUDES src JSON)
if(MSVC AND DIFFZILLA_FAULT_TESTS)
    target_compile_definitions(diffzilla_diff_linked_failure_tests PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_options(diffzilla_diff_linked_failure_tests PRIVATE "$<$<CONFIG:Release>:/Zi>")
    target_link_options(diffzilla_diff_linked_failure_tests PRIVATE "$<$<CONFIG:Release>:/DEBUG:FULL>")
endif()
diffzilla_add_test(fold_read LIBS diffzilla_project TIMEOUT 90 ONE_ENTRY)
diffzilla_add_test(diff_latency LIBS diffzilla_diff_project JSON TIMEOUT 180 RUN_SERIAL LABELS timing ONE_ENTRY)
diffzilla_add_test(diff_weak_latency LIBS diffzilla_diff_project JSON TIMEOUT 180 RUN_SERIAL LABELS timing ONE_ENTRY)
diffzilla_add_test(diff_policy LIBS diffzilla_diff TIMEOUT 30)
diffzilla_add_test(diff_objdiff_controls TARGET diffzilla_diff_objdiff_compare
    SOURCES tools/diff_objdiff_compare.cpp LIBS diffzilla_diff diffzilla_process INCLUDES src
    JSON TIMEOUT 30 ONE_ENTRY ARGS --self-test)
diffzilla_add_fault_test(diff LIBS diffzilla_diff_project)
diffzilla_add_test(diff_configuration_workflow LIBS diffzilla_project TIMEOUT 90 ONE_ENTRY)
diffzilla_add_fault_test(diff_mask LIBS diffzilla_diff_project)
diffzilla_add_test(diff_mask_project LIBS diffzilla_diff_project TIMEOUT 90)
diffzilla_add_test(diff_mask_compare LIBS diffzilla_diff TIMEOUT 90)
diffzilla_add_test(diff_mask_report LIBS diffzilla_diff_report TIMEOUT 90)
diffzilla_add_test(diff_mask_usage LIBS diffzilla_diff TIMEOUT 90)
diffzilla_add_test(diff_masks TARGET diffzilla_diff_mask_tests LIBS diffzilla_diff diffzilla_project TIMEOUT 90)
diffzilla_add_test(diff_settings LIBS diffzilla_project TIMEOUT 90)
diffzilla_add_fault_test(diff_object_settings LIBS diffzilla_project)
if(MSVC AND DIFFZILLA_FAULT_TESTS)
    target_compile_options(diffzilla_diff_object_settings_failure_tests PRIVATE "$<$<CONFIG:Release>:/Zi>")
    target_link_options(diffzilla_diff_object_settings_failure_tests PRIVATE "$<$<CONFIG:Release>:/DEBUG:FULL>")
endif()
diffzilla_add_test(diff_emission LIBS diffzilla_diff_report_project JSON)
diffzilla_add_test(diff_weak_project LIBS diffzilla_diff_project)
diffzilla_add_test(link_alias LIBS diffzilla_diff_report_project INCLUDES src tests JSON TIMEOUT 120)
diffzilla_add_test(reference_alias LIBS diffzilla_diff_report_project diffzilla_diff_package INCLUDES src tests
    DEFINES EXPECTED_EXPORTER_VERSION="${PROJECT_VERSION}" JSON TIMEOUT 120)
diffzilla_add_test(common_allocation LIBS diffzilla_diff_report_project diffzilla_diff_package INCLUDES src tests
    DEFINES EXPECTED_EXPORTER_VERSION="${PROJECT_VERSION}" JSON TIMEOUT 120)
diffzilla_add_workflow(common_symbols_workflow tests/common_symbols_workflow.py ARGS --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_weak_project_workflow tests/diff_weak_project_workflow.py ARGS
    --driver "$<TARGET_FILE:diffzilla_weak_package_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_fault_test(diff_ownership_range LIBS diffzilla_diff_project)
diffzilla_add_test(diff_ownership_range LIBS diffzilla_diff_project)
diffzilla_add_test(diff_ordinary_repair LIBS diffzilla_diff_project TIMEOUT 180)
diffzilla_add_workflow(diff_ordinary_repair_workflow tests/diff_ordinary_repair_workflow.py TIMEOUT 240 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_ordinary_repair_tests>" --cli "$<TARGET_FILE:diffzilla>"
    --verifier "${CMAKE_CURRENT_SOURCE_DIR}/tools/verify_export.py")
diffzilla_add_test(diff_weak_removal LIBS diffzilla_diff_project TIMEOUT 180)
diffzilla_add_workflow(diff_weak_removal_workflow tests/diff_weak_removal_workflow.py TIMEOUT 240 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_weak_removal_tests>"
    --verifier "${CMAKE_CURRENT_SOURCE_DIR}/tools/verify_export.py")
diffzilla_add_fault_test(diff_weak_removal LIBS diffzilla_diff_project)
diffzilla_add_test(diff_weak_declaration_repair LIBS diffzilla_diff_project TIMEOUT 180)
diffzilla_add_workflow(diff_weak_declaration_repair_workflow tests/diff_weak_declaration_repair_workflow.py TIMEOUT 240
    ARGS --driver "$<TARGET_FILE:diffzilla_diff_weak_declaration_repair_tests>" --cli "$<TARGET_FILE:diffzilla>"
    --verifier "${CMAKE_CURRENT_SOURCE_DIR}/tools/verify_export.py")
diffzilla_add_test(diff_weak_repair LIBS diffzilla_diff_project TIMEOUT 180)
diffzilla_add_workflow(diff_weak_repair_workflow tests/diff_weak_repair_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_weak_repair_tests>" --cli "$<TARGET_FILE:diffzilla>"
    --verifier "${CMAKE_CURRENT_SOURCE_DIR}/tools/verify_export.py")
diffzilla_add_test_program(diffzilla_replicated_package_tests LIBS diffzilla_diff_package JSON)
diffzilla_add_workflow(replicated_package_workflow tests/replicated_package_workflow.py TIMEOUT 300 ARGS
    --objects "$<TARGET_FILE:diffzilla_diff_replicated_object_tests>"
    --weak "$<TARGET_FILE:diffzilla_diff_replicated_weak_tests>"
    --reader "$<TARGET_FILE:diffzilla_replicated_package_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_test(diff_package LIBS diffzilla_diff_package diffzilla_diff_project diffzilla_diff_report_project JSON)
diffzilla_add_test(diff_pairing LIBS diffzilla_diff_package diffzilla_diff_project)
diffzilla_add_test(diff_invalidation LIBS diffzilla_diff_project JSON TIMEOUT 180)
diffzilla_add_test(diff_incremental LIBS diffzilla_diff_project JSON TIMEOUT 180)
diffzilla_add_test(diff_project LIBS diffzilla_diff_project TIMEOUT 90)
diffzilla_add_test(diff_weak_report LIBS diffzilla_diff_report_project JSON)
diffzilla_add_test(diff_report_project LIBS diffzilla_diff_report_project JSON DEFINES DIFFZILLA_SOURCE_ROOT="${CMAKE_CURRENT_SOURCE_DIR}")
diffzilla_add_fault_test(diff_mask_report LIBS diffzilla_diff_report)
diffzilla_add_fault_test(diff_report LIBS diffzilla_diff_report_project JSON)
diffzilla_add_test(diff_package_mask_report LIBS diffzilla_diff_report_project JSON)
diffzilla_add_test(diff_report_package LIBS diffzilla_diff_report_project JSON)
diffzilla_add_test(diff_unit_types LIBS diffzilla_diff_report_project JSON)
diffzilla_add_test(output_read_observer LIBS diffzilla_diff_report_project JSON)
diffzilla_add_fault_test(diff_image_capture LIBS diffzilla_diff_report_project INCLUDES src JSON)
diffzilla_add_fault_test(diff_image_comparison_cache LIBS diffzilla_diff_report_project INCLUDES src JSON)
diffzilla_add_fault_test(diff_image_comparison_pool LIBS diffzilla_diff_report_project Threads::Threads INCLUDES src)
diffzilla_add_fault_test(diff_image_run LIBS diffzilla_diff_report_project INCLUDES src JSON)
diffzilla_add_fault_test(diff_image_dependencies LIBS diffzilla_diff_report_project INCLUDES src)
diffzilla_add_test(diff_image_dependencies LIBS diffzilla_diff_report_project INCLUDES src JSON TIMEOUT 90)
diffzilla_add_test_entry(diff_image_dependency_latency COMMAND diffzilla_diff_image_dependencies_tests --benchmark
    TIMEOUT 180 RUN_SERIAL LABELS timing)
diffzilla_add_test(diff_image_normalization LIBS diffzilla_diff_report_project Threads::Threads INCLUDES src JSON
    TIMEOUT 90 ONE_ENTRY)
diffzilla_add_test_entry(diff_image_normalization_latency COMMAND diffzilla_diff_image_normalization_tests --benchmark
    TIMEOUT 240 RUN_SERIAL LABELS timing)
diffzilla_add_fault_test(diff_image_normalization SOURCES tests/diff_image_normalization_tests.cpp
    LIBS diffzilla_diff_report_project Threads::Threads INCLUDES src JSON DEFINES DIFFZILLA_NORMALIZATION_FAILURE_TESTS=1)
diffzilla_add_test(diff_image_definition LIBS diffzilla_diff_report_project INCLUDES src JSON TIMEOUT 90 ONE_ENTRY)
diffzilla_add_fault_test(diff_image_definition SOURCES tests/diff_image_definition_tests.cpp
    LIBS diffzilla_diff_report_project INCLUDES src JSON DEFINES DIFFZILLA_DEFINITION_FAILURE_TESTS=1)
diffzilla_add_test(diff_image_progress LIBS diffzilla_diff_report_project Threads::Threads INCLUDES src JSON TIMEOUT 60
    ONE_ENTRY)
diffzilla_add_test(diff_image_comparison_pool LIBS diffzilla_diff_report_project Threads::Threads INCLUDES src
    TIMEOUT 60)
diffzilla_add_test(diff_image_comparison_cache LIBS diffzilla_diff_report_project INCLUDES src JSON)
diffzilla_add_test(project_backing LIBS diffzilla_project INCLUDES src JSON ONE_ENTRY)
diffzilla_add_test_entry(project_backing_latency COMMAND diffzilla_project_backing_tests --benchmark TIMEOUT 180
    RUN_SERIAL LABELS timing)
diffzilla_add_fault_test(project_backing SOURCES tests/project_backing_tests.cpp LIBS diffzilla_project INCLUDES src JSON)
diffzilla_add_test(diff_image_inputs TARGET diffzilla_diff_image_input_tests LIBS diffzilla_diff_report_project
    INCLUDES src JSON)
diffzilla_add_test(diff_image_store LIBS diffzilla_diff_report_project INCLUDES src JSON)
diffzilla_add_test(diff_image_capture LIBS diffzilla_diff_report_project INCLUDES src JSON)
diffzilla_add_test(diff_image_coverage LIBS diffzilla_diff_report_project INCLUDES src)
diffzilla_add_test(diff_image_masks TARGET diffzilla_diff_image_mask_tests LIBS diffzilla_diff_report_project INCLUDES src
    JSON)
diffzilla_add_test(diff_image_layout LIBS diffzilla_diff_report_project INCLUDES src tests)
diffzilla_add_test(diff_numbered_links LIBS diffzilla_diff_report_project INCLUDES src tests JSON)
diffzilla_add_test(diff_ownerless LIBS diffzilla_diff_report_project INCLUDES src tests JSON TIMEOUT 180
    ARGS -- --cli "$<TARGET_FILE:diffzilla>")
add_dependencies(diffzilla_diff_ownerless_tests diffzilla)
diffzilla_add_test(diff_report_comdat LIBS diffzilla_diff_report_project INCLUDES src tests JSON TIMEOUT 300
    ARGS -- --cli "$<TARGET_FILE:diffzilla>")
add_dependencies(diffzilla_diff_report_comdat_tests diffzilla)
diffzilla_add_test(diff_report_unproven LIBS diffzilla_diff_report_project INCLUDES src tests JSON TIMEOUT 300
    ARGS -- --cli "$<TARGET_FILE:diffzilla>")
add_dependencies(diffzilla_diff_report_unproven_tests diffzilla)
diffzilla_add_test_entry(diff_ownerless_scale COMMAND diffzilla_diff_ownerless_tests --benchmark TIMEOUT 600 RUN_SERIAL
    LABELS timing)
diffzilla_add_test(table_leads LIBS diffzilla_diff_report_project INCLUDES src tests)
diffzilla_add_test(diff_unnamed_data LIBS diffzilla_diff_report_project INCLUDES src tests JSON)
diffzilla_add_test(diff_repeated_bases LIBS diffzilla_diff_report_project INCLUDES src tests JSON)
diffzilla_add_test(constant_ranges LIBS diffzilla_diff_report_project INCLUDES src tests JSON)
diffzilla_add_test(diff_mapped_place LIBS diffzilla_diff_report_project INCLUDES src tests)
diffzilla_add_test(image_table_leads LIBS diffzilla_diff_report_project diffzilla_query diffzilla_rpc_codec INCLUDES src tests JSON)
diffzilla_add_test(diff_report_json LIBS diffzilla_diff_report_project INCLUDES src JSON)
diffzilla_add_test(report_file LIBS diffzilla_query INCLUDES src ONE_ENTRY)
diffzilla_add_test(diff_linked_todo LIBS diffzilla_diff_report_project INCLUDES src tests JSON)
diffzilla_add_test(diff_image_scopes TARGET diffzilla_diff_image_scope_tests LIBS diffzilla_diff_report_project JSON)
diffzilla_add_test(diff_report LIBS diffzilla_diff_report)
diffzilla_add_fault_test(diff_literal LIBS diffzilla_diff_package diffzilla_project)
diffzilla_add_test(diff_literal_packages TARGET diffzilla_diff_literal_package_tests
    LIBS diffzilla_diff_package diffzilla_project ONE_ENTRY)
diffzilla_add_test(diff_literals TARGET diffzilla_diff_literal_tests LIBS diffzilla_diff JSON ONE_ENTRY
    ARGS "${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/diff-literals")
diffzilla_add_fault_test(diff_record LIBS diffzilla_diff_project JSON)
diffzilla_add_fault_test(diff_replica LIBS diffzilla_diff_project JSON)
diffzilla_add_test(diff_replicas TARGET diffzilla_diff_replica_tests LIBS diffzilla_diff_project diffzilla_project
    INCLUDES src JSON)
diffzilla_add_test(diff_records TARGET diffzilla_diff_record_tests LIBS diffzilla_diff_project JSON)
diffzilla_add_test(native_absolute LIBS diffzilla_diff_project diffzilla_diff_package)
diffzilla_add_test(diff_absolute LIBS diffzilla_diff_project diffzilla_diff_package)
diffzilla_add_test(diff_generated LIBS diffzilla_diff_project diffzilla_diff_package)
diffzilla_add_test(diff_data_view LIBS diffzilla_diff)
diffzilla_add_test(diff_typed_value LIBS diffzilla_diff)
diffzilla_add_test(diff_data LIBS diffzilla_diff)
diffzilla_add_test(diff_padding_policy LIBS diffzilla_diff TIMEOUT 90)
diffzilla_add_test(diff_padding LIBS diffzilla_diff_project TIMEOUT 90)
diffzilla_add_test(diff_compare LIBS diffzilla_diff TIMEOUT 90)
diffzilla_add_test(diff_archive LIBS diffzilla_diff TIMEOUT 90)
diffzilla_add_test(diff_coff_storage LIBS diffzilla_diff INCLUDES src TIMEOUT 90)
diffzilla_add_test(weak_package LIBS diffzilla_diff_package ONE_ENTRY)
diffzilla_add_workflow(weak_package_workflow tests/weak_package_workflow.py TIMEOUT 240 ARGS
    --driver "$<TARGET_FILE:diffzilla_weak_package_tests>"
    --verifier "${CMAKE_CURRENT_SOURCE_DIR}/tools/verify_export.py" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_test(weak_unit LIBS diffzilla_project diffzilla_diff TIMEOUT 90 ONE_ENTRY)
diffzilla_add_workflow(weak_unit_independent tests/weak_unit_workflow.py ARGS
    --driver "$<TARGET_FILE:diffzilla_weak_unit_tests>")
diffzilla_add_workflow(weak_fallback_values_workflow tests/weak_fallback_values_workflow.py ARGS
    --driver "$<TARGET_FILE:diffzilla_weak_unit_tests>")
diffzilla_add_test(weak_ordinary_unit LIBS diffzilla_diff_project diffzilla_diff_package TIMEOUT 180)
diffzilla_add_workflow(weak_ordinary_unit_workflow tests/weak_ordinary_unit_workflow.py TIMEOUT 240 ARGS
    --driver "$<TARGET_FILE:diffzilla_weak_ordinary_unit_tests>")
diffzilla_add_workflow(weak_ordinary_package_workflow tests/weak_ordinary_package_workflow.py TIMEOUT 600 ARGS
    --driver "$<TARGET_FILE:diffzilla_weak_ordinary_unit_tests>"
    --verifier "${CMAKE_CURRENT_SOURCE_DIR}/tools/verify_export.py" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_test(weak_compiler_bytes SOURCES tests/weak_compiler_bytes_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_diff_project INCLUDES src tools JSON TIMEOUT 90)
diffzilla_add_workflow(weak_compiler_predicate_workflow tests/weak_compiler_predicate_workflow.py ARGS
    --driver "$<TARGET_FILE:diffzilla_weak_compiler_bytes_tests>")
diffzilla_add_test(weak_compiler_publication SOURCES tests/weak_compiler_publication_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_diff_project diffzilla_diff_package INCLUDES src tools JSON TIMEOUT 180)
diffzilla_add_workflow(weak_compiler_publication_workflow tests/weak_compiler_publication_workflow.py TIMEOUT 300
    ARGS --driver "$<TARGET_FILE:diffzilla_weak_compiler_publication_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_test(weak_ordinary LIBS diffzilla_project)
diffzilla_add_test(diff_replicated_weak LIBS diffzilla_diff_project JSON TIMEOUT 240)
diffzilla_add_workflow(diff_replicated_weak_workflow tests/diff_replicated_weak_workflow.py TIMEOUT 300 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_replicated_weak_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_fault_test(diff_replicated_weak SOURCES tests/diff_replicated_weak_tests.cpp
    LIBS diffzilla_diff_project JSON DEFINES DIFFZILLA_REPLICA_WEAK_FAILURE_TEST=1)
diffzilla_add_test(diff_replicated_object LIBS diffzilla_project JSON TIMEOUT 240)
diffzilla_add_workflow(diff_replicated_object_workflow tests/diff_replicated_object_workflow.py TIMEOUT 300 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_replicated_object_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_fault_test(diff_replicated_object SOURCES tests/diff_replicated_object_tests.cpp
    LIBS diffzilla_project JSON DEFINES DIFFZILLA_OBJECT_FAILURE_TEST=1)
diffzilla_add_test(diff_replicated_routing LIBS diffzilla_diff_project JSON TIMEOUT 180)
diffzilla_add_workflow(diff_replicated_routing_workflow tests/diff_replicated_routing_workflow.py TIMEOUT 300 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_replicated_routing_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_fault_test(diff_replicated_routing SOURCES tests/diff_replicated_routing_tests.cpp
    LIBS diffzilla_diff_project JSON DEFINES DIFFZILLA_ROUTING_FAILURE_TEST=1)
diffzilla_add_test(reference_intent SOURCES tests/reference_intent_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_diff_project INCLUDES tools)
diffzilla_add_test(diff_replicated_adoption LIBS diffzilla_diff_project JSON TIMEOUT 240)
diffzilla_add_workflow(diff_replicated_adoption_workflow tests/diff_replicated_adoption_workflow.py TIMEOUT 300 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_replicated_adoption_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_fault_test(diff_replicated_adoption SOURCES tests/diff_replicated_adoption_tests.cpp
    LIBS diffzilla_diff_project JSON DEFINES DIFFZILLA_ADOPTION_FAILURE_TEST=1)
diffzilla_add_test(diff_replicated_policy LIBS diffzilla_diff_project JSON TIMEOUT 180)
diffzilla_add_workflow(diff_replicated_policy_workflow tests/diff_replicated_policy_workflow.py TIMEOUT 240 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_replicated_policy_tests>")
diffzilla_add_fault_test(diff_replicated_policy SOURCES tests/diff_replicated_policy_tests.cpp
    LIBS diffzilla_diff_project JSON DEFINES DIFFZILLA_POLICY_FAILURE_TEST=1)
diffzilla_add_test(diff_replicated_lifecycle LIBS diffzilla_diff_project JSON TIMEOUT 180)
diffzilla_add_workflow(diff_replicated_lifecycle_workflow tests/diff_replicated_lifecycle_workflow.py TIMEOUT 240
    ARGS --driver "$<TARGET_FILE:diffzilla_diff_replicated_lifecycle_tests>")
diffzilla_add_workflow(replicated_compiler_lifecycle_workflow tests/replicated_compiler_lifecycle_workflow.py TIMEOUT 300
    ARGS --driver "$<TARGET_FILE:diffzilla_diff_replicated_lifecycle_tests>")
diffzilla_add_fault_test(diff_replicated_lifecycle SOURCES tests/diff_replicated_lifecycle_tests.cpp
    LIBS diffzilla_diff_project JSON DEFINES DIFFZILLA_LIFECYCLE_FAILURE_TEST=1)
diffzilla_add_test(diff_replicated_review LIBS diffzilla_diff_project JSON TIMEOUT 180)
diffzilla_add_workflow(diff_replicated_review_workflow tests/diff_replicated_review_workflow.py TIMEOUT 240 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_replicated_review_tests>")
diffzilla_add_workflow(replicated_compiler_review_workflow tests/replicated_compiler_review_workflow.py TIMEOUT 240
    ARGS --driver "$<TARGET_FILE:diffzilla_diff_replicated_review_tests>")
diffzilla_add_workflow(replicated_data_replay tests/replicated_data_replay_tests.py TIMEOUT 240 ARGS
    --review "$<TARGET_FILE:diffzilla_diff_replicated_review_tests>"
    --objects "$<TARGET_FILE:diffzilla_diff_replicated_object_tests>"
    --weak "$<TARGET_FILE:diffzilla_diff_replicated_weak_tests>"
    --adoption "$<TARGET_FILE:diffzilla_diff_replicated_adoption_tests>")
diffzilla_add_workflow(replicated_payload_replay tests/replicated_payload_replay_tests.py TIMEOUT 300 ARGS
    --review "$<TARGET_FILE:diffzilla_diff_replicated_review_tests>"
    --objects "$<TARGET_FILE:diffzilla_diff_replicated_object_tests>"
    --weak "$<TARGET_FILE:diffzilla_diff_replicated_weak_tests>"
    --adoption "$<TARGET_FILE:diffzilla_diff_replicated_adoption_tests>")
diffzilla_add_workflow(replicated_records_replay tests/replicated_records_replay_tests.py TIMEOUT 300 ARGS
    --review "$<TARGET_FILE:diffzilla_diff_replicated_review_tests>"
    --objects "$<TARGET_FILE:diffzilla_diff_replicated_object_tests>"
    --weak "$<TARGET_FILE:diffzilla_diff_replicated_weak_tests>"
    --adoption "$<TARGET_FILE:diffzilla_diff_replicated_adoption_tests>"
    --lifecycle "$<TARGET_FILE:diffzilla_diff_replicated_lifecycle_tests>")
diffzilla_add_workflow(replicated_lifecycle_replay tests/replicated_lifecycle_replay_tests.py TIMEOUT 300 ARGS
    --review "$<TARGET_FILE:diffzilla_diff_replicated_review_tests>"
    --objects "$<TARGET_FILE:diffzilla_diff_replicated_object_tests>"
    --weak "$<TARGET_FILE:diffzilla_diff_replicated_weak_tests>"
    --adoption "$<TARGET_FILE:diffzilla_diff_replicated_adoption_tests>"
    --lifecycle "$<TARGET_FILE:diffzilla_diff_replicated_lifecycle_tests>")
diffzilla_add_workflow(replicated_policy_replay tests/replicated_policy_replay_tests.py TIMEOUT 300 ARGS
    --objects "$<TARGET_FILE:diffzilla_diff_replicated_object_tests>"
    --weak "$<TARGET_FILE:diffzilla_diff_replicated_weak_tests>"
    --adoption "$<TARGET_FILE:diffzilla_diff_replicated_adoption_tests>"
    --policy "$<TARGET_FILE:diffzilla_diff_replicated_policy_tests>")
diffzilla_add_workflow(replicated_role_replay tests/replicated_role_replay_tests.py TIMEOUT 300 ARGS
    --objects "$<TARGET_FILE:diffzilla_diff_replicated_object_tests>"
    --weak "$<TARGET_FILE:diffzilla_diff_replicated_weak_tests>"
    --adoption "$<TARGET_FILE:diffzilla_diff_replicated_adoption_tests>"
    --policy "$<TARGET_FILE:diffzilla_diff_replicated_policy_tests>")
diffzilla_add_test_program(diffzilla_replicated_admission_capture LIBS diffzilla_diff_project JSON)
diffzilla_add_workflow(replicated_alias_replay tests/replicated_alias_replay_tests.py TIMEOUT 300 ARGS
    --objects "$<TARGET_FILE:diffzilla_diff_replicated_object_tests>"
    --weak "$<TARGET_FILE:diffzilla_diff_replicated_weak_tests>"
    --adoption "$<TARGET_FILE:diffzilla_diff_replicated_adoption_tests>"
    --capture "$<TARGET_FILE:diffzilla_replicated_admission_capture>")
diffzilla_add_workflow(replicated_weak_replay tests/replicated_weak_replay_tests.py TIMEOUT 300 ARGS
    --objects "$<TARGET_FILE:diffzilla_diff_replicated_object_tests>"
    --weak "$<TARGET_FILE:diffzilla_diff_replicated_weak_tests>"
    --adoption "$<TARGET_FILE:diffzilla_diff_replicated_adoption_tests>"
    --capture "$<TARGET_FILE:diffzilla_replicated_admission_capture>")
diffzilla_add_workflow(replicated_admission_replay tests/replicated_admission_replay_tests.py TIMEOUT 300 ARGS
    --objects "$<TARGET_FILE:diffzilla_diff_replicated_object_tests>"
    --weak "$<TARGET_FILE:diffzilla_diff_replicated_weak_tests>"
    --adoption "$<TARGET_FILE:diffzilla_diff_replicated_adoption_tests>"
    --capture "$<TARGET_FILE:diffzilla_replicated_admission_capture>")
diffzilla_add_workflow(replicated_package_declarations tests/replicated_package_declaration_tests.py TIMEOUT 300 ARGS
    --objects "$<TARGET_FILE:diffzilla_diff_replicated_object_tests>"
    --weak "$<TARGET_FILE:diffzilla_diff_replicated_weak_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(replicated_package_verification tests/replicated_package_verification_tests.py TIMEOUT 900
    ARGS --objects "$<TARGET_FILE:diffzilla_diff_replicated_object_tests>"
    --weak "$<TARGET_FILE:diffzilla_diff_replicated_weak_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(replicated_diff_workflow tests/replicated_diff_workflow.py TIMEOUT 900 ARGS
    --objects "$<TARGET_FILE:diffzilla_diff_replicated_object_tests>"
    --weak "$<TARGET_FILE:diffzilla_diff_replicated_weak_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(grouped_section_workflow tests/grouped_section_workflow.py TIMEOUT 300 ARGS
    --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(resource_toolchain_probe tests/resource_toolchain_probe_tests.py TIMEOUT 30)
diffzilla_add_workflow(import_library_probe tests/import_library_probe_tests.py TIMEOUT 30)
diffzilla_add_workflow(import_name_proof_workflow tests/import_name_proof_workflow.py ARGS
    --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(import_names_workflow tests/import_names_workflow.py TIMEOUT 300 ARGS
    --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(symbol_leads_workflow tests/symbol_leads_workflow.py ARGS
    --cli "$<TARGET_FILE:diffzilla>" --verifier "${CMAKE_CURRENT_SOURCE_DIR}/tools/verify_export.py")
diffzilla_add_workflow(coverage_counts_claims_and_witness_hints tests/coverage_counts_claims_and_witness_hints.py ARGS
    --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(names_list_workflow tests/names_list_workflow.py TIMEOUT 300 ARGS
    --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(inline_table_report_workflow tests/inline_table_report_workflow.py TIMEOUT 300 ARGS
    --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_fault_test(diff_replicated_review SOURCES tests/diff_replicated_review_tests.cpp
    LIBS diffzilla_diff_project JSON DEFINES DIFFZILLA_REPLICATED_DATA_FAILURE_TEST=1)
diffzilla_add_test(replicated LIBS diffzilla_project TIMEOUT 90 ONE_ENTRY)
diffzilla_add_workflow(replicated_workflow tests/replicated_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_replicated_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_fault_test(replicated SOURCES tests/replicated_tests.cpp
    LIBS diffzilla_project DEFINES DIFFZILLA_REPLICATED_FAILURE_TEST=1)
diffzilla_add_test(native_weak LIBS diffzilla_project diffzilla_diff_project diffzilla_diff_package TIMEOUT 90 ONE_ENTRY)
diffzilla_add_workflow(weak_edit_request_workflow tests/weak_edit_request_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_native_weak_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_test(diff_score_deltas LIBS diffzilla_diff_report JSON)
diffzilla_add_test(diff_coff LIBS diffzilla_diff TIMEOUT 90)
diffzilla_add_test(diff_omf LIBS diffzilla_diff_report_project JSON INCLUDES src)
diffzilla_add_test(diff_omf_library LIBS diffzilla_diff_project INCLUDES src TIMEOUT 120)
diffzilla_add_test(diff_pdb LIBS diffzilla_diff TIMEOUT 90 ONE_ENTRY)
diffzilla_add_fault_test(diff_pdb SOURCES tests/diff_pdb_tests.cpp LIBS diffzilla_diff)
diffzilla_add_test(diff_codeview LIBS diffzilla_diff)
diffzilla_add_fault_test(diff_codeview SOURCES tests/diff_codeview_tests.cpp LIBS diffzilla_diff)
diffzilla_add_test(diff_weak_declarations TARGET diffzilla_diff_weak_declaration_tests LIBS diffzilla_diff TIMEOUT 30)
diffzilla_add_workflow(weak_link_probe tests/weak_link_probe_tests.py TIMEOUT 90 ARGS
    --reader "$<TARGET_FILE:diffzilla_diff_coff_tests>")
diffzilla_add_workflow(comdat_link_probe tests/comdat_link_probe_tests.py TIMEOUT 60)
diffzilla_add_test(process_output LIBS diffzilla_process)
diffzilla_add_test(toolchain_environment LIBS diffzilla_process)
diffzilla_add_test(toolchain_profile LIBS diffzilla_diff_project)
diffzilla_add_workflow(toolchain_workflow tests/toolchain_workflow.py ARGS --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_test(toolchain_capture LIBS diffzilla_process ONE_ENTRY)
diffzilla_add_fault_test(process LIBS diffzilla_process)
diffzilla_add_test(process_build_runner LIBS diffzilla_process TIMEOUT 90 ONE_ENTRY)
diffzilla_add_test(process_runner LIBS diffzilla_process TIMEOUT 90 ONE_ENTRY)
diffzilla_add_test(process_cleanup LIBS diffzilla_process TIMEOUT 240 ONE_ENTRY LABELS serial)
diffzilla_add_test(code_analysis SOURCES tests/code_analysis_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_listing diffzilla_code_analysis Zydis Threads::Threads INCLUDES src tests TIMEOUT 180)
diffzilla_add_test(listing_read SOURCES tests/listing_read_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_query diffzilla_code_analysis Zydis Threads::Threads INCLUDES src tools TIMEOUT 180)
diffzilla_add_test(listing SOURCES tests/listing_tests.cpp tools/allocation_counter.cpp LIBS diffzilla_listing
    TIMEOUT 180)
diffzilla_add_test(scan LIBS diffzilla_listing diffzilla_diff_project INCLUDES src TIMEOUT 180)
diffzilla_add_test(code_fields SOURCES tests/code_fields_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_listing diffzilla_code_analysis INCLUDES src TIMEOUT 180)
diffzilla_add_test(named_index LIBS diffzilla_listing diffzilla_code_analysis INCLUDES src TIMEOUT 180)
diffzilla_add_fault_test(named_index LIBS diffzilla_listing diffzilla_code_analysis INCLUDES src)
diffzilla_add_test(task LIBS diffzilla_listing TIMEOUT 180)
diffzilla_add_test(listing_query LIBS diffzilla_listing TIMEOUT 180)
diffzilla_add_test(model LIBS diffzilla_core)
diffzilla_add_test(coff LIBS diffzilla_core)
diffzilla_add_test(coff_weak LIBS diffzilla_diff TIMEOUT 90)
diffzilla_add_workflow(coff_weak_independent tests/coff_weak_workflow.py TIMEOUT 90 ARGS
    --driver "$<TARGET_FILE:diffzilla_coff_weak_tests>")
diffzilla_add_workflow(native_weak_core_probe tests/native_weak_core_probe_tests.py TIMEOUT 90 ARGS
    --driver "$<TARGET_FILE:diffzilla_coff_weak_tests>")
diffzilla_add_test(fold LIBS diffzilla_project)
diffzilla_add_test(image LIBS diffzilla_project)
diffzilla_add_test(coff_metadata LIBS diffzilla_project)
diffzilla_add_test(project LIBS diffzilla_project)
diffzilla_add_test(project_io LIBS diffzilla_project)
diffzilla_add_test(edit LIBS diffzilla_project)
diffzilla_add_test(editor_save LIBS diffzilla_project)
diffzilla_add_test(changes LIBS diffzilla_project)
diffzilla_add_test(incremental_save LIBS diffzilla_project)
diffzilla_add_test(edit_request LIBS diffzilla_project)
diffzilla_add_test(operations SOURCES tests/operations_tests.cpp tools/allocation_counter.cpp LIBS diffzilla_project)
diffzilla_add_test(seed LIBS diffzilla_project)
diffzilla_add_test(allocation LIBS diffzilla_project)
diffzilla_add_test(symbol_growth LIBS diffzilla_project)
diffzilla_add_test(string_literal_names LIBS diffzilla_diff)
diffzilla_add_test(diff_missing_references LIBS diffzilla_diff_report_project INCLUDES src JSON)
diffzilla_add_test(symbol LIBS diffzilla_project)
diffzilla_add_test(export LIBS diffzilla_project diffzilla_listing)
diffzilla_add_test(data_view LIBS diffzilla_project INCLUDES src JSON)
diffzilla_add_test(storage_proof_bytes SOURCES tests/storage_proof_bytes_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_code_analysis Zydis INCLUDES src tools)
diffzilla_add_test(switch_storage_v2 SOURCES tests/switch_storage_v2_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_diff_project diffzilla_query INCLUDES src JSON TIMEOUT 180)
diffzilla_add_test(switch_storage_adoption LIBS diffzilla_project INCLUDES src JSON
    TIMEOUT "$<IF:$<CONFIG:Debug>,1200,240>")
diffzilla_add_test(switch_storage_key LIBS diffzilla_project INCLUDES src TIMEOUT 180)
diffzilla_add_test(comparison_storage SOURCES tests/comparison_storage_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_diff_project diffzilla_diff_package INCLUDES src tools JSON)
diffzilla_add_test(switch_shared_ja LIBS diffzilla_project JSON)
# Scoped allocation probes are linked only into test/benchmark executables.
diffzilla_add_test(query SOURCES tests/query_tests.cpp tools/allocation_counter.cpp LIBS diffzilla_query
    INCLUDES tools src TIMEOUT 180)
diffzilla_add_test(query_capabilities TARGET diffzilla_query_capability_tests
    SOURCES tests/query_capability_tests.cpp tools/allocation_counter.cpp LIBS diffzilla_query TIMEOUT 180)
diffzilla_add_test(query_ordering SOURCES tests/query_ordering_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_query INCLUDES tools TIMEOUT 60 ONE_ENTRY)
diffzilla_add_test(query_paging LIBS diffzilla_query Threads::Threads TIMEOUT 180 ONE_ENTRY)
diffzilla_add_test(indexed_record_table SOURCES tests/indexed_record_table_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_project Threads::Threads INCLUDES src tools TIMEOUT 240 ONE_ENTRY)
diffzilla_add_test_program(diffzilla_index_rebuild_control EXCLUDE_FROM_ALL
    SOURCES tests/indexed_record_table_tests.cpp tools/allocation_counter.cpp LIBS diffzilla_project Threads::Threads
    INCLUDES src tools DEFINES DIFFZILLA_INDEX_REBUILD_CONTROL=1)
diffzilla_add_fault_test(indexed_record_table SOURCES tests/indexed_record_table_tests.cpp
    LIBS diffzilla_project Threads::Threads INCLUDES src DEFINES DIFFZILLA_INDEXED_RECORD_TABLE_FAILURES=1)
diffzilla_add_test(record_table SOURCES tests/record_table_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_project Threads::Threads INCLUDES src tools TIMEOUT 240 ONE_ENTRY)
diffzilla_add_test_program(diffzilla_record_table_copy_control EXCLUDE_FROM_ALL
    SOURCES tests/record_table_tests.cpp tools/allocation_counter.cpp LIBS diffzilla_project Threads::Threads
    INCLUDES src tools DEFINES DIFFZILLA_RECORD_TABLE_COPY_CONTROL=1)
# Explicit Release-only failure gate; no injected allocator branch in ordinary tests.
diffzilla_add_fault_test(record_table SOURCES tests/record_table_tests.cpp
    LIBS diffzilla_project Threads::Threads INCLUDES src DEFINES DIFFZILLA_RECORD_TABLE_FAILURES=1)
diffzilla_add_test(project_read SOURCES tests/project_read_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_query Threads::Threads INCLUDES src tools TIMEOUT 180 ONE_ENTRY)
diffzilla_add_test(model_load SOURCES tests/model_load_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_project diffzilla_query INCLUDES src tools TIMEOUT 180)
diffzilla_add_fault_test(model_load SOURCES tests/model_load_tests.cpp LIBS diffzilla_project diffzilla_query INCLUDES src)
diffzilla_add_test(code_layout_read SOURCES tests/code_layout_read_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_project diffzilla_code_analysis INCLUDES src tools TIMEOUT 180)
diffzilla_add_fault_test(code_layout_read SOURCES tests/code_layout_read_tests.cpp
    LIBS diffzilla_project diffzilla_code_analysis INCLUDES src)
diffzilla_add_test(text_format SOURCES tests/text_format_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_listing diffzilla_code_analysis INCLUDES src tools TIMEOUT 60 ONE_ENTRY)
diffzilla_add_fault_test(text_format SOURCES tests/text_format_tests.cpp
    LIBS diffzilla_listing diffzilla_code_analysis INCLUDES src)
diffzilla_add_fault_test(serialization LIBS diffzilla_project)
# End-to-end save commit and export allocation failures (F20); Release only.
diffzilla_add_fault_test(publication LIBS diffzilla_query)
diffzilla_add_fault_test(create_module_publication LIBS diffzilla_diff_report_project INCLUDES src JSON)
diffzilla_add_fault_test(toml_constructor SYSTEM_INCLUDES "${DIFFZILLA_TOML_INCLUDE_DIR}")
if(DIFFZILLA_FAULT_TESTS)
    target_compile_features(diffzilla_toml_constructor_failure_tests PRIVATE cxx_std_20)
endif()
diffzilla_add_fault_test(project_read SOURCES tests/project_read_tests.cpp
    LIBS diffzilla_query Threads::Threads INCLUDES src)
diffzilla_add_test(query_record_ranges SOURCES tests/query_record_ranges_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_query INCLUDES src tools TIMEOUT 180 ONE_ENTRY)
diffzilla_add_test(query_order_preparation SOURCES tests/query_order_preparation_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_query Threads::Threads INCLUDES src tools TIMEOUT 180 ONE_ENTRY)
# Explicit Release CI gate: Debug STL proxy allocation can terminate in noexcept.
# Fault injection is compiled only into this executable, not ordinary probes.
diffzilla_add_fault_test(query_cache LIBS diffzilla_query INCLUDES src)
diffzilla_add_test(project_origin SOURCES tests/project_origin_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_project TIMEOUT 30)
diffzilla_add_test(revision_editor SOURCES tests/revision_editor_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_project INCLUDES src tools TIMEOUT 240)
diffzilla_add_test(listing_reuse LIBS diffzilla_listing INCLUDES src)
# Interactive edit regression gates: exact work receipts plus coarse wall-clock
# bounds (DIFFZILLA_TIMING_GATE_SCALE relaxes them on a loaded machine).
diffzilla_add_test(timing_gates LIBS diffzilla_listing INCLUDES src TIMEOUT 300 RUN_SERIAL LABELS timing ONE_ENTRY)
diffzilla_add_test(project_transaction SOURCES tests/project_transaction_tests.cpp tools/allocation_counter.cpp
    LIBS diffzilla_project INCLUDES src tools TIMEOUT 180 ONE_ENTRY)
find_package(Python3 3.11 REQUIRED COMPONENTS Interpreter)
diffzilla_add_workflow(diff_replica_workflow tests/diff_replica_workflow.py ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_replica_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_capture_limit_workflow tests/diff_capture_limit_workflow.py ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_report_project_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_record_workflow tests/diff_record_workflow.py ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_record_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(record_sizes_workflow tests/record_sizes_workflow.py ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_record_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(alignment_workflow tests/alignment_workflow.py TIMEOUT 300 ARGS
    --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(literal_names_workflow tests/literal_names_workflow.py TIMEOUT 300 ARGS
    --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(link_aliases_workflow tests/link_aliases_workflow.py TIMEOUT 300 ARGS
    --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(reference_aliases_workflow tests/reference_aliases_workflow.py TIMEOUT 300 ARGS
    --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(generated_roles_workflow tests/generated_roles_workflow.py TIMEOUT 300 ARGS
    --cli "$<TARGET_FILE:diffzilla>" --driver "$<TARGET_FILE:diffzilla_diff_generated_tests>")
diffzilla_add_workflow(image_mode_workflow tests/image_mode_workflow.py TIMEOUT 300 ARGS
    --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(image_mask_workflow tests/image_mask_workflow.py ARGS --cli "$<TARGET_FILE:diffzilla>"
    --driver "$<TARGET_FILE:diffzilla_diff_mask_project_tests>")
diffzilla_add_workflow(omf_library_workflow tests/omf_library_workflow.py TIMEOUT 120 ARGS
    --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(library_modules_workflow tests/library_modules_workflow.py TIMEOUT 300 ARGS
    --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_absolute_workflow tests/diff_absolute_workflow.py ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_absolute_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_generated_workflow tests/diff_generated_workflow.py ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_generated_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_padding_workflow tests/diff_padding_workflow.py ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_padding_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_literal_workflow tests/diff_literal_workflow.py ARGS
    --native "$<TARGET_FILE:diffzilla_diff_literal_package_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_encoding_index tools/generate_encoding_index.py ARGS --check)
diffzilla_add_workflow(source_classification_retained tests/source_classification_retained.py TIMEOUT 90 ARGS
    --driver "$<TARGET_FILE:diffzilla_comparison_storage_tests>")
diffzilla_add_workflow(storage_compiler_publication_workflow tests/storage_compiler_publication_workflow.py TIMEOUT 180
    ARGS --native-test "$<TARGET_FILE:diffzilla_comparison_storage_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(source_classification_compiler_native tests/source_classification_compiler_workflow.py TIMEOUT 180
    ARGS --native-test "$<TARGET_FILE:diffzilla_comparison_storage_tests>")
diffzilla_add_workflow(diff_package_workflow tests/diff_package_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_package_tests>")
diffzilla_add_workflow(native_absolute_workflow tests/native_absolute_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_native_absolute_tests>")
diffzilla_add_workflow(seh_toolchain_probe tests/seh_toolchain_probe_tests.py)
diffzilla_add_workflow(diff_package_cli_workflow tests/diff_package_cli_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_package_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_emission_workflow tests/diff_emission_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_emission_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(fold_read_provenance tests/fold_read_workflow.py ARGS
    --driver "$<TARGET_FILE:diffzilla_fold_read_tests>")
diffzilla_add_workflow(diff_mask_cli_workflow tests/diff_mask_cli_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_mask_project_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(post_link_mapping_workflow tests/post_link_mapping_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_post_link_mapping_tests>" --cli "$<TARGET_FILE:diffzilla>"
    --export-driver "$<TARGET_FILE:diffzilla_post_link_export_tests>")
diffzilla_add_workflow(data_view_compiler_workflow tests/data_view_compiler_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_data_view_compiler_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_configuration_provenance tests/diff_configuration_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_configuration_workflow_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_pdb_cli_workflow tests/diff_pdb_cli_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_project_tests>" --types-reader "$<TARGET_FILE:diffzilla_diff_codeview_tests>"
    --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_link_project_cli_workflow tests/diff_link_project_cli_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_link_symbol_tests>" --cli "$<TARGET_FILE:diffzilla>"
    --type-driver "$<TARGET_FILE:diffzilla_diff_link_project_tests>")
diffzilla_add_workflow(link_inputs_draft_workflow tests/link_inputs_draft_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_link_symbol_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_link_symbol_cli_workflow tests/diff_link_symbol_cli_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_link_symbol_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_link_objects_cli_workflow tests/diff_link_objects_cli_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_link_objects_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_pe_rules_cli_workflow tests/diff_pe_rules_cli_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_pe_rules_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(resource_inputs_cli_workflow tests/resource_inputs_cli_workflow.py TIMEOUT 90 ARGS
    --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(resource_file_toolchain tests/resource_file_toolchain_tests.py TIMEOUT 90 ARGS
    --driver "$<TARGET_FILE:diffzilla_resource_file_probe_tests>")
diffzilla_add_workflow(resource_output_toolchain tests/resource_output_toolchain_tests.py TIMEOUT 90 ARGS
    --driver "$<TARGET_FILE:diffzilla_resource_output_probe_tests>")
diffzilla_add_workflow(resource_extraction_toolchain tests/resource_extraction_toolchain_tests.py TIMEOUT 90 ARGS
    --driver "$<TARGET_FILE:diffzilla_resource_extraction_probe_tests>")
diffzilla_add_workflow(diff_resources_cli_workflow tests/diff_resources_cli_workflow.py TIMEOUT 90 ARGS
    --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(export_resources_cli_workflow tests/export_resources_cli_workflow.py TIMEOUT 90 ARGS
    --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_imports_cli_workflow tests/diff_imports_cli_workflow.py TIMEOUT 90 ARGS
    --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_linked_cli_workflow tests/diff_linked_cli_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_linked_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_cli_workflow tests/diff_cli_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_project_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_report_workflow tests/diff_report_workflow.py LABELS scale ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_project_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_report_unit_scope_workflow tests/diff_report_unit_scope_workflow.py TIMEOUT 300 ARGS
    --cli "$<TARGET_FILE:diffzilla>")
if(WIN32)
    diffzilla_add_test_program(diffzilla_record_fake_tool)
    target_compile_features(diffzilla_record_fake_tool PRIVATE cxx_std_20)
    diffzilla_add_workflow(record_standin tests/record_standin_tests.py TIMEOUT 300 ARGS
        --standin "$<TARGET_FILE:diffzilla-record>" --fake-tool "$<TARGET_FILE:diffzilla_record_fake_tool>"
        --cli "$<TARGET_FILE:diffzilla>" --cmake "${CMAKE_COMMAND}" --cmake-generator "${CMAKE_GENERATOR}")
    diffzilla_add_workflow(toolchain_capture_cli tests/toolchain_capture_cli.py ARGS
        --cli "$<TARGET_FILE:diffzilla>")
endif()
diffzilla_add_workflow(diff_weak_report_workflow tests/diff_weak_report_workflow.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_weak_report_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_package_report_workflow tests/diff_package_report_workflow.py ARGS
    --driver "$<TARGET_FILE:diffzilla_diff_project_tests>" --cli "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(diff_replicated_probe tests/diff_replicated_probe_tests.py TIMEOUT 60)
diffzilla_add_workflow(diff_toolchain_probe tests/diff_toolchain_probe_tests.py TIMEOUT 30)
diffzilla_add_workflow(comparison_storage_verifier tests/comparison_storage_workflow.py)
diffzilla_add_workflow(switch_storage_v2_verifier tests/switch_storage_verifier_tests.py TIMEOUT 180)
set(switch_cli_service_args)
if(DIFFZILLA_BUILD_SERVICE)
    set(switch_cli_service_args --service "$<TARGET_FILE:diffzilla-service>")
endif()
foreach(case review refuse large prerequisites sizes)
    diffzilla_add_workflow(switch_storage_cli_${case} tests/switch_storage_cli_workflow.py TIMEOUT 90 ARGS
        --cli "$<TARGET_FILE:diffzilla>" --case "${case}" ${switch_cli_service_args})
endforeach()
diffzilla_add_workflow(switch_storage_v2_workflow tests/switch_storage_v2_workflow.py TIMEOUT 180 ARGS
    --cli "$<TARGET_FILE:diffzilla>" --work-dir "${CMAKE_CURRENT_BINARY_DIR}/switch-v2-proof/$<CONFIG>")

diffzilla_add_test_program(diffzilla_fixture_driver LIBS diffzilla_core)
if(MSVC)
    get_filename_component(diffzilla_compiler_dir "${CMAKE_CXX_COMPILER}" DIRECTORY)
    find_program(DIFFZILLA_DUMPBIN NAMES dumpbin.exe HINTS "${diffzilla_compiler_dir}" NO_DEFAULT_PATH REQUIRED)
    find_program(DIFFZILLA_MSVC_LINK NAMES link.exe HINTS "${diffzilla_compiler_dir}" NO_DEFAULT_PATH REQUIRED)
    find_program(DIFFZILLA_MSVC_LIB NAMES lib.exe HINTS "${diffzilla_compiler_dir}" NO_DEFAULT_PATH REQUIRED)
    # The ground-truth fixture is i386 whatever the host toolset is.
    find_program(DIFFZILLA_MSVC_CL_X86 NAMES cl.exe HINTS "${diffzilla_compiler_dir}/../x86" NO_DEFAULT_PATH)
    set(diffzilla_proof_arguments --dumpbin "${DIFFZILLA_DUMPBIN}" --link "${DIFFZILLA_MSVC_LINK}")
else()
    set(diffzilla_proof_arguments --parser-only)
    message(STATUS "Non-MSVC build: COFF proof will use the independent parser/evaluator only")
endif()
set(diffzilla_fold_proof_arguments)
set(diffzilla_alias_link_arguments)
if(MSVC)
    set(diffzilla_alias_link_arguments --link "${DIFFZILLA_MSVC_LINK}")
    set(diffzilla_fold_proof_arguments --dumpbin "${DIFFZILLA_DUMPBIN}")
endif()
diffzilla_add_workflow(reference_alias_export_workflow tests/reference_alias_export_workflow.py TIMEOUT 180 ARGS
    --cli "$<TARGET_FILE:diffzilla>" ${diffzilla_alias_link_arguments})
diffzilla_add_workflow(folded_cli_workflow tests/fold_cli_workflow.py ARGS --cli "$<TARGET_FILE:diffzilla>"
    --native "$<TARGET_FILE:diffzilla_fold_tests>" --verifier "${CMAKE_CURRENT_SOURCE_DIR}/tools/verify_export.py")
diffzilla_add_workflow(folded_export_workflow tests/fold_export_workflow.py TIMEOUT 300 ARGS
    --native "$<TARGET_FILE:diffzilla_fold_tests>"
    --work-dir "${CMAKE_CURRENT_BINARY_DIR}/fold-proof/$<CONFIG>" ${diffzilla_fold_proof_arguments})
diffzilla_add_workflow(coff_order_verifier tests/coff_order_verifier_tests.py TIMEOUT 180)
diffzilla_add_workflow(coff_independent tests/verify_coff.py TIMEOUT 180 ARGS
    --driver "$<TARGET_FILE:diffzilla_fixture_driver>"
    --work-dir "${CMAKE_CURRENT_BINARY_DIR}/proof/$<CONFIG>" ${diffzilla_proof_arguments})
diffzilla_add_workflow(native_workflow tests/native_workflow.py TIMEOUT 180 ARGS --cli "$<TARGET_FILE:diffzilla>"
    --work-dir "${CMAKE_CURRENT_BINARY_DIR}/native-proof/$<CONFIG>")
diffzilla_add_workflow(changes_workflow tests/changes_workflow.py TIMEOUT 180 ARGS --cli "$<TARGET_FILE:diffzilla>"
    --work-dir "${CMAKE_CURRENT_BINARY_DIR}/changes-proof/$<CONFIG>")
diffzilla_add_workflow(native_files tests/native_files_tests.py TIMEOUT 120)

diffzilla_add_workflow(synthetic_fixture tests/synthetic_fixture_tests.py TIMEOUT 300)
diffzilla_add_workflow(synthetic_mapping_workflow tests/synthetic_mapping_workflow.py TIMEOUT 300 ARGS
    --cli "$<TARGET_FILE:diffzilla>" --work-dir "${CMAKE_CURRENT_BINARY_DIR}/synthetic-proof/$<CONFIG>")
# The same workflow below a deep root: its journal, history and repacked
# files exceed MAX_PATH, so physical I/O must use extended-length paths.
string(REPEAT "d" 40 DIFFZILLA_DEEP_DIRECTORY)
set(DIFFZILLA_DEEP_ROOT "${CMAKE_CURRENT_BINARY_DIR}/deep-path-proof/${DIFFZILLA_DEEP_DIRECTORY}/${DIFFZILLA_DEEP_DIRECTORY}")
file(MAKE_DIRECTORY "${DIFFZILLA_DEEP_ROOT}")
diffzilla_add_workflow(deep_path_workflow tests/synthetic_mapping_workflow.py TIMEOUT 300 ARGS
    --cli "$<TARGET_FILE:diffzilla>" --work-dir "${DIFFZILLA_DEEP_ROOT}/$<CONFIG>")

diffzilla_add_workflow(export_verifier tools/verify_export.py TIMEOUT 180 ARGS --self-check)
diffzilla_add_workflow(export_verifier_workflow tests/export_verifier_tests.py TIMEOUT 180 ARGS
    --cli "$<TARGET_FILE:diffzilla>" --work-dir "${CMAKE_CURRENT_BINARY_DIR}/export_verifier-proof/$<CONFIG>")
diffzilla_add_workflow(export_suite_workflow tests/export_suite_tests.py TIMEOUT 180 ARGS
    --cli "$<TARGET_FILE:diffzilla>" --work-dir "${CMAKE_CURRENT_BINARY_DIR}/export_suite-proof/$<CONFIG>")
diffzilla_add_workflow(pe_header_refusal_workflow tests/pe_header_refusal_workflow.py TIMEOUT 120 ARGS
    --cli "$<TARGET_FILE:diffzilla>" --work-dir "${CMAKE_CURRENT_BINARY_DIR}/pe_header_refusal-proof/$<CONFIG>")
if(DIFFZILLA_MSVC_CL_X86)
    diffzilla_add_workflow(ground_truth_workflow tests/ground_truth_workflow.py TIMEOUT 300 ARGS
        --cl "${DIFFZILLA_MSVC_CL_X86}" --lib "${DIFFZILLA_MSVC_LIB}" --link "${DIFFZILLA_MSVC_LINK}"
        --dumpbin "${DIFFZILLA_DUMPBIN}" --cli "$<TARGET_FILE:diffzilla>"
        --work-dir "${CMAKE_CURRENT_BINARY_DIR}/ground-truth-proof/$<CONFIG>")
    diffzilla_add_workflow(bigobj_compiler tests/bigobj_compiler_tests.py ARGS --cl "${DIFFZILLA_MSVC_CL_X86}"
        --reader "$<TARGET_FILE:diffzilla_diff_coff_tests>"
        --work-dir "${CMAKE_CURRENT_BINARY_DIR}/bigobj-proof/$<CONFIG>")
elseif(MSVC)
    message(STATUS "No x86 cl.exe beside the host compiler: the ground-truth mapping gate will not run")
endif()
diffzilla_add_test_entry(cli_help COMMAND diffzilla --help PASS_REGULAR_EXPRESSION "Usage: diffzilla")
diffzilla_add_workflow(build_version tests/build_version_tests.py ARGS "${CMAKE_COMMAND}")
diffzilla_add_test_entry(cli_version COMMAND diffzilla --version
    PASS_REGULAR_EXPRESSION "diffzilla ${PROJECT_VERSION}")
diffzilla_add_test_entry(cli_invalid COMMAND diffzilla --unknown WILL_FAIL)

diffzilla_add_workflow(test_registration tests/test_registration_workflow.py TIMEOUT 600 LABELS toolchain
    ARGS --cmake "${CMAKE_COMMAND}" --ctest "${CMAKE_CTEST_COMMAND}" --generator "${CMAKE_GENERATOR}"
    # One argument: Ninja has no platform, and a separate empty argument would be taken as missing.
    "--platform=${CMAKE_GENERATOR_PLATFORM}")
if(WIN32)
    diffzilla_add_workflow(cli_read_contention tests/cli_read_contention_workflow.py ARGS --cli "$<TARGET_FILE:diffzilla>")
endif()
# The Python data-view verifier; fixtures from outside the repository come only from the environment.
diffzilla_add_workflow(data_view_verifier tools/test_data_views.py ISOLATED)
# Every report field a window reads is one a native writer still writes.
diffzilla_add_workflow(report_field_contract tools/check_report_fields.py ISOLATED)
# Every tracked text file is valid UTF-8 with no signs of a wrong-codepage round trip.
diffzilla_add_workflow(text_encoding tools/check_text_encoding.py ISOLATED)

diffzilla_add_test(create_module LIBS diffzilla_diff_report_project INCLUDES src tests JSON TIMEOUT 180)
diffzilla_add_workflow(create_module_workflow tests/create_module_workflow.py ARGS --exe "$<TARGET_FILE:diffzilla>")
diffzilla_add_workflow(create_module_edited_preview_workflow tests/create_module_workflow.py ARGS
    --exe "$<TARGET_FILE:diffzilla>" --edited-preview)
diffzilla_add_test(create_module_scale TARGET diffzilla_create_module_scale SOURCES tests/create_module_scale.cpp LIBS diffzilla_diff_report_project INCLUDES src tests JSON ONE_ENTRY TIMEOUT 900 RUN_SERIAL LABELS timing)
diffzilla_add_test_entry(create_module_scale_owned_data COMMAND diffzilla_create_module_scale --owned-data TIMEOUT 900 RUN_SERIAL LABELS timing)

diffzilla_add_test(diff_name_proposals LIBS diffzilla_diff_report_project INCLUDES src tests JSON TIMEOUT 180)
diffzilla_add_workflow(diff_name_proposals_workflow tests/diff_name_proposals_workflow.py ARGS --exe "$<TARGET_FILE:diffzilla>" --driver "$<TARGET_FILE:diffzilla_diff_name_proposals_tests>")
diffzilla_add_test(diff_own LIBS diffzilla_diff_report_project INCLUDES src tests JSON)
diffzilla_add_workflow(diff_own_workflow tests/diff_own_workflow.py ARGS --exe "$<TARGET_FILE:diffzilla>" ISOLATED)
diffzilla_add_test(diff_image_figures LIBS diffzilla_diff_report_project INCLUDES src tests JSON)

diffzilla_add_test(diff_engine_agreement LIBS diffzilla_diff_report_project INCLUDES src tests JSON)
diffzilla_add_test(diff_object_order LIBS diffzilla_diff_report_project INCLUDES src tests JSON)

diffzilla_add_test(diff_locate_rank LIBS diffzilla_diff_report_project INCLUDES src tests JSON TIMEOUT 180)

diffzilla_add_test(create_module_move LIBS diffzilla_diff_report_project INCLUDES src tests JSON)
diffzilla_add_workflow(create_module_move_cli_workflow tests/create_module_move_workflow.py ARGS
    --kind cli --driver "$<TARGET_FILE:diffzilla_create_module_move_tests>" --exe "$<TARGET_FILE:diffzilla>")

diffzilla_add_test(diff_batch21_fix1 LIBS diffzilla_diff_report_project INCLUDES src tests JSON TIMEOUT 180)
