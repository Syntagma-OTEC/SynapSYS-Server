# Checks the files listed in SHA256SUMS against their hashes. These files must match the other
# repository byte for byte, so an edit to one of them has to land in both repositories together
# with a new manifest.
#
#   cmake -DROOT=<repository root> -P src/shared/CheckManifest.cmake              check
#   cmake -DROOT=<repository root> -DUPDATE=ON -P src/shared/CheckManifest.cmake  rewrite the hashes
#
# Line endings are read as LF, so a checkout with CRLF endings passes too.

if(NOT ROOT)
    message(FATAL_ERROR "Pass -DROOT=<repository root>")
endif()

set(manifest "${ROOT}/src/shared/SHA256SUMS")
file(STRINGS "${manifest}" lines)

set(updated "")
set(failed "")
foreach(line IN LISTS lines)
    if(NOT line MATCHES "^([0-9a-f]+)  (.+)$")
        message(FATAL_ERROR "Bad line in SHA256SUMS: ${line}")
    endif()
    set(expected "${CMAKE_MATCH_1}")
    set(path "${CMAKE_MATCH_2}")

    if(NOT EXISTS "${ROOT}/${path}")
        list(APPEND failed "${path} (missing)")
        continue()
    endif()
    file(READ "${ROOT}/${path}" content)
    string(REPLACE "\r\n" "\n" content "${content}")
    string(SHA256 actual "${content}")

    string(APPEND updated "${actual}  ${path}\n")
    if(NOT actual STREQUAL expected)
        list(APPEND failed "${path}")
    endif()
endforeach()

if(UPDATE)
    file(WRITE "${manifest}" "${updated}")
    message(STATUS "SHA256SUMS rewritten")
elseif(failed)
    list(JOIN failed "\n  " failedText)
    message(FATAL_ERROR "Changed without a new manifest:\n  ${failedText}\n"
                        "Make the same change in the other repository, then rewrite the manifest with -DUPDATE=ON.")
else()
    message(STATUS "Shared files match SHA256SUMS")
endif()
