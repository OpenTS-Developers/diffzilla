# Keep the pinned upstream amalgamation unchanged. MSVC's std::map constructors
# allocate a sentinel; toml++ 3.4.0's unconditional noexcept would terminate on
# allocation failure. Derive constructor/result specifications from their
# actual operations and permit allocation failure while retaining source paths.
function(_diffzilla_toml_replace_required variable old new)
    string(FIND "${${variable}}" "${old}" position)
    if(position EQUAL -1)
        message(FATAL_ERROR "The pinned toml++ compatibility pattern is missing; review the overlay")
    endif()
    string(LENGTH "${old}" pattern_length)
    math(EXPR tail_start "${position}+${pattern_length}")
    string(SUBSTRING "${${variable}}" ${tail_start} -1 tail)
    string(FIND "${tail}" "${old}" duplicate)
    if(NOT duplicate EQUAL -1)
        message(FATAL_ERROR "The toml++ compatibility pattern is ambiguous")
    endif()
    string(REPLACE "${old}" "${new}" result "${${variable}}")
    set(${variable} "${result}" PARENT_SCOPE)
endfunction()

function(diffzilla_prepare_toml source destination result_variable)
    file(SHA256 "${source}" upstream_hash)
    if(NOT upstream_hash STREQUAL "6b5172ad4dd6519aec67b919181fa7a38a2234131e5b2afa232dfe444819783e")
        message(FATAL_ERROR "toml++ pin changed; review its constructor compatibility overlay")
    endif()
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${source}")
    file(READ "${source}" header)
    _diffzilla_toml_replace_required(header "\n\t\ttable() noexcept;"
        "\n\t\ttable() noexcept(std::is_nothrow_default_constructible_v<map_type>);")
    _diffzilla_toml_replace_required(header "\n\t\ttable(table&& other) noexcept;"
        "\n\t\ttable(table&& other) noexcept(std::is_nothrow_move_constructible_v<map_type>);")
    _diffzilla_toml_replace_required(header "\n\ttable::table() noexcept\n"
        "\n\ttable::table() noexcept(std::is_nothrow_default_constructible_v<map_type>)\n")
    _diffzilla_toml_replace_required(header "\n\ttable::table(table && other) noexcept //"
        "\n\ttable::table(table && other) noexcept(std::is_nothrow_move_constructible_v<map_type>) //")
    _diffzilla_toml_replace_required(header "\n\t\toperator parse_result() && noexcept\n"
        "\n\t\toperator parse_result() && noexcept(std::is_nothrow_constructible_v<parse_result, table&&>)\n")
    _diffzilla_toml_replace_required(header "\n\t\texplicit utf8_reader(U&& source, String&& source_path = {}) noexcept(\n\t\t\tstd::is_nothrow_constructible_v<utf8_byte_stream<T>, U&&>)"
        "\n\t\texplicit utf8_reader(U&& source, String&& source_path = {})")
    # String values allocate when a sanitized settings table is copied.
    _diffzilla_toml_replace_required(header "\n\t\tvalue(const value& other) noexcept //"
        "\n\t\tvalue(const value& other) noexcept(std::is_nothrow_copy_constructible_v<value_type>) //")
    _diffzilla_toml_replace_required(header "\n\t\tvalue(const value& other, value_flags flags) noexcept //"
        "\n\t\tvalue(const value& other, value_flags flags) noexcept(std::is_nothrow_copy_constructible_v<value_type>) //")
    _diffzilla_toml_replace_required(header "\n\t\tvalue& operator=(const value& rhs) noexcept\n"
        "\n\t\tvalue& operator=(const value& rhs) noexcept(std::is_nothrow_copy_assignable_v<value_type>)\n")
    string(PREPEND header "// diffzilla build overlay: allocating TOML constructor/parser exception boundaries.\n")
    file(MAKE_DIRECTORY "${destination}")
    set(output "${destination}/toml.hpp")
    set(previous "")
    if(EXISTS "${output}")
        file(READ "${output}" previous)
    endif()
    if(NOT previous STREQUAL header)
        file(WRITE "${output}" "${header}")
    endif()
    set(${result_variable} "${destination}" PARENT_SCOPE)
endfunction()
