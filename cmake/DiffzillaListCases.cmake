# POST_BUILD step: ask a test program for its cases and store the answer for one configuration.
# Inputs: EXE, OUT, MODE (native|qt), NAME, and QT_BIN for a program that loads Qt.
# Any problem fails the build. The old list goes first, so a failed run can't leave a stale list behind:
# the loader then registers a red <name>.NOT_DISCOVERED test.
file(REMOVE "${OUT}")
get_filename_component(out_dir "${OUT}" DIRECTORY)
file(MAKE_DIRECTORY "${out_dir}")

if(QT_BIN)
    set(ENV{QT_QPA_PLATFORM} offscreen)
    set(ENV{PATH} "${QT_BIN};$ENV{PATH}")
endif()
if(MODE STREQUAL "qt")
    set(args -functions)
else()
    set(args --list)
endif()

execute_process(COMMAND "${EXE}" ${args}
    RESULT_VARIABLE code OUTPUT_VARIABLE out ERROR_VARIABLE err TIMEOUT 60)
if(NOT code EQUAL 0)
    message(FATAL_ERROR "Test discovery failed for ${NAME}: '${EXE} ${args}' returned '${code}'.\n${err}")
endif()

string(REPLACE "\r" "" out "${out}")
string(REGEX REPLACE "\n$" "" out "${out}")
string(REPLACE "\n" ";" lines "${out}")
set(cases "")
foreach(line IN LISTS lines)
    if(MODE STREQUAL "qt")
        string(REGEX REPLACE "\\(\\)$" "" line "${line}")
    endif()
    if(NOT line MATCHES "^[A-Za-z0-9_-]+$")
        message(FATAL_ERROR "Test discovery for ${NAME}: '${line}' is not a valid case name.")
    endif()
    string(APPEND cases "${line}\n")
endforeach()
if(cases STREQUAL "")
    message(FATAL_ERROR "Test discovery for ${NAME}: the program lists zero cases. A test program must list at least one.")
endif()
file(WRITE "${OUT}" "${cases}")
