if(TARGET diffzilla_service AND BUILD_TESTING)
    diffzilla_add_test(service_build_settings LIBS diffzilla_service TIMEOUT 90 ONE_ENTRY)
    foreach(case IN ITEMS 5 6 7 8 10 11 12 13)
        add_test(NAME service_build_settings.simple_pair_A12_${case}
                 COMMAND diffzilla_service_build_settings_tests ${case})
        set_tests_properties(service_build_settings.simple_pair_A12_${case} PROPERTIES TIMEOUT 90)
    endforeach()
endif()
