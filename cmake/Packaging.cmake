#[=======================================================================[
Packaging.cmake

CPack configuration for producing a distributable .tar.gz.
Included from the top-level CMakeLists.txt.

Build a package with:
  cpack --preset linux-release
#]=======================================================================]

set(CPACK_PACKAGE_NAME "synapsys-server")
set(CPACK_PACKAGE_VENDOR "SynapSYS")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "SynapSYS Server")
set(CPACK_PACKAGE_INSTALL_DIRECTORY "${PROJECT_NAME}")

# The archive is named for what it runs on: a build against glibc does not
# start on musl (Alpine), nor an x86_64 build on ARM.
execute_process(COMMAND ${CMAKE_CXX_COMPILER} -dumpmachine
                OUTPUT_VARIABLE _synapsys_triple OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
set(_synapsys_target "linux")
if(_synapsys_triple MATCHES "musl")
    string(APPEND _synapsys_target "-musl")
endif()
string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" _synapsys_cpu)
set(CPACK_PACKAGE_FILE_NAME "${CPACK_PACKAGE_NAME}-${PROJECT_VERSION}-${_synapsys_target}-${_synapsys_cpu}")

# Packages carry stripped binaries; the build tree keeps its symbols.
set(CPACK_STRIP_FILES TRUE)

set(CPACK_GENERATOR "TGZ")

# A source package is what the repository holds, never what a working copy
# picked up beside it: an operator's .env, a build tree, a log, the invite
# codes and the console's secrets would otherwise go out with the sources.
# Escaped twice: cpack reads them back from a generated file.
set(CPACK_SOURCE_IGNORE_FILES
    "/\\\\.git/"
    "/\\\\.idea/"
    "/build/"
    "/cmake-build-[^/]*/"
    "/\\\\.env(\\\\..*)?$"
    "\\\\.log(\\\\.[0-9]+)?$"
    "/invite_codes\\\\.json$"
    "/console-secrets\\\\.txt$"
    "/synapsys_credentials\\\\.txt$"
)

include(CPack)
