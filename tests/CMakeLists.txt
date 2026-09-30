# ---------------------------------------------------------------------------
# Unit tests
#
# Each test is its own executable, for two reasons: a crash in one cannot take
# the rest of the suite down with it, and each one compiles only the
# translation units it actually exercises. That second point is why this does
# not require the application to be refactored into a library first - the
# crypto and protocol code under test has no dependency on the UI.
#
# Run with:  ctest --test-dir <builddir> --output-on-failure
# ---------------------------------------------------------------------------

find_package(Qt6 REQUIRED COMPONENTS Test)

# Registers <name>.cpp as a test executable, plus any production .cpp files it
# needs linked in.
function(synapsys_add_test name)
    add_executable(${name} ${name}.cpp ${ARGN})
    target_include_directories(${name} PRIVATE
            ${CMAKE_SOURCE_DIR}                 # so tests include "src/..." like the app does
            ${CMAKE_CURRENT_SOURCE_DIR}         # for fixture .inc files
    )
    target_link_libraries(${name} PRIVATE
            Qt6::Test
            Qt6::Core
            Sodium::sodium
    )
    add_test(NAME ${name} COMMAND ${name})
endfunction()

synapsys_add_test(tst_ratelimiter)        # header-only
synapsys_add_test(tst_invitecodeservice)  # header-only
synapsys_add_test(tst_authutils)          # header-only
synapsys_add_test(tst_role)             # header-only
synapsys_add_test(tst_framing)          # header-only
synapsys_add_test(tst_fieldcipher ${CMAKE_SOURCE_DIR}/src/services/FieldCipher.cpp)
