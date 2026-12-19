cmake_minimum_required(VERSION 3.25)

function(read_git variable)
    execute_process(COMMAND git --no-optional-locks -C "${SOURCE_DIR}" ${ARGN}
        RESULT_VARIABLE status OUTPUT_VARIABLE value OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET TIMEOUT 10)
    if(status STREQUAL "0")
        set(${variable} "${value}" PARENT_SCOPE)
    else()
        set(${variable} "" PARENT_SCOPE)
    endif()
endfunction()

set(display "${VERSION}")
set(commit "")
# A linked worktree has a .git file. An archive inside another repository has neither.
if(EXISTS "${SOURCE_DIR}/.git")
    read_git(commit rev-parse --verify HEAD)
endif()
if(commit MATCHES "^[0-9a-f]+$")
    string(SUBSTRING "${commit}" 0 8 short)
    read_git(changes status --porcelain --untracked-files=no)
    read_git(release rev-parse --verify "refs/tags/v${VERSION}^{commit}")
    if(changes OR (NOT DIFFZILLA_RELEASE_BUILD AND NOT release STREQUAL commit))
        if(release AND NOT release STREQUAL commit)
            read_git(base merge-base "${release}" "${commit}")
        endif()
        if(release AND base STREQUAL release)
            read_git(count rev-list --count "${release}..${commit}")
            if(count GREATER 0)
                string(APPEND display "+${count}")
            endif()
        elseif(NOT release)
            read_git(description describe --tags --match "v*" --long "${commit}")
            if(description MATCHES "-([0-9]+)-g[0-9a-f]+$")
                string(APPEND display "-dev.${CMAKE_MATCH_1}")
            endif()
        endif()
        if(changes)
            string(APPEND short ", modified")
        endif()
        string(APPEND display " (${short})")
    endif()
else()
    set(commit "")
endif()

string(TIMESTAMP day "%Y-%m-%d" UTC)
file(CONFIGURE OUTPUT "${OUTPUT}" CONTENT [=[
constexpr char version_text[] = "@display@";
constexpr char full_commit[] = "@commit@";
constexpr char build_day[] = "@day@";
]=] @ONLY)
