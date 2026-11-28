# Keep the pinned upstream amalgamation unchanged. nlohmann::json 3.12.0
# destroys nested values iteratively from a heap-allocated stack inside its
# noexcept destructor, so an allocation failure there terminates the process.
# The overlay lets that flattening fail: the remaining children are destroyed
# recursively instead. Writing through a null value also marks it an object before allocating,
# so a failure there leaves an object with nothing behind it, which flattening must step over.
# Every other declaration and behavior is unchanged.
function(_diffzilla_json_replace_required variable old new)
    string(FIND "${${variable}}" "${old}" position)
    if(position EQUAL -1)
        message(FATAL_ERROR "The pinned nlohmann::json compatibility pattern is missing; review the overlay")
    endif()
    string(LENGTH "${old}" pattern_length)
    math(EXPR tail_start "${position}+${pattern_length}")
    string(SUBSTRING "${${variable}}" ${tail_start} -1 tail)
    string(FIND "${tail}" "${old}" duplicate)
    if(NOT duplicate EQUAL -1)
        message(FATAL_ERROR "The nlohmann::json compatibility pattern is ambiguous")
    endif()
    string(REPLACE "${old}" "${new}" result "${${variable}}")
    set(${variable} "${result}" PARENT_SCOPE)
endfunction()

function(diffzilla_prepare_json source destination result_variable)
    file(SHA256 "${source}" upstream_hash)
    if(NOT upstream_hash STREQUAL "aaf127c04cb31c406e5b04a63f1ae89369fccde6d8fa7cdda1ed4f32dfc5de63")
        message(FATAL_ERROR "nlohmann::json pin changed; review its destruction compatibility overlay")
    endif()
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${source}")
    file(READ "${source}" header)
    _diffzilla_json_replace_required(header
        "                // flatten the current json_value to a heap-allocated stack\n                std::vector<basic_json> stack;\n"
        "                // flatten the current json_value to a heap-allocated stack\n                std::vector<basic_json> stack;\n                // diffzilla overlay: flattening may fail to allocate; whatever is\n                // left is then destroyed recursively, by the containers and stack.\n                try\n                {\n")
    _diffzilla_json_replace_required(header
        "                    // it's now safe that current_item get destructed\n                    // since it doesn't have any children\n                }\n            }\n"
        "                    // it's now safe that current_item get destructed\n                    // since it doesn't have any children\n                }\n                }\n                catch (...) // NOLINT(bugprone-empty-catch)\n                {\n                }\n            }\n")
    _diffzilla_json_replace_required(header
        "                    if (current_item.is_array())\n                    {\n                        std::move(current_item.m_data.m_value.array->begin()"
        "                    if (current_item.is_array() && current_item.m_data.m_value.array != nullptr)\n                    {\n                        std::move(current_item.m_data.m_value.array->begin()")
    _diffzilla_json_replace_required(header
        "                    else if (current_item.is_object())\n                    {\n                        for (auto&& it : *current_item.m_data.m_value.object)"
        "                    else if (current_item.is_object() && current_item.m_data.m_value.object != nullptr)\n                    {\n                        for (auto&& it : *current_item.m_data.m_value.object)")
    string(PREPEND header "// diffzilla build overlay: allocation-tolerant nested value destruction.\n")
    file(MAKE_DIRECTORY "${destination}")
    set(output "${destination}/json.hpp")
    set(previous "")
    if(EXISTS "${output}")
        file(READ "${output}" previous)
    endif()
    if(NOT previous STREQUAL header)
        file(WRITE "${output}" "${header}")
    endif()
    set(${result_variable} "${destination}" PARENT_SCOPE)
endfunction()
