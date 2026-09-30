cmake_minimum_required(VERSION 3.21)
project(SynapSYS-Server
        VERSION 0.9.1
        LANGUAGES CXX
)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

# ---------------------------------------------------------------------------
# Build type
# ---------------------------------------------------------------------------
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE "Release" CACHE STRING "Build type" FORCE)
    set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS "Debug" "Release" "RelWithDebInfo")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_AUTOMOC ON)
set(CMAKE_INCLUDE_CURRENT_DIR ON)

option(ENABLE_LTO "Enable interprocedural/link-time optimization in Release builds" ON)
option(ENABLE_PACKAGING "Include CPack packaging rules" ON)
option(BUILD_TOOLS "Build the tools/ helper executables (e.g. idKeygen)" ON)

# ---------------------------------------------------------------------------
# Compiler warnings & hardening
#
# Warnings apply to every config. The hardening flags are only meaningful in
# optimized builds. This target is Linux-only, so - unlike the Qt client's
# CMakeLists, which has to skip these on Windows - RELRO/BIND_NOW are always
# applicable here.
# ---------------------------------------------------------------------------
add_compile_options(-Wall -Wextra -Wpedantic)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    # Position-independent everywhere, so ASLR applies to the executable
    # itself and not only to the libraries it loads.
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
    add_compile_options(-Wformat -Werror=format-security)
    add_compile_options($<$<CONFIG:Release,RelWithDebInfo>:-fstack-protector-strong>)
    add_compile_options($<$<CONFIG:Release,RelWithDebInfo>:-fstack-clash-protection>)
    add_compile_definitions($<$<CONFIG:Release,RelWithDebInfo>:_FORTIFY_SOURCE=2>)
    add_compile_definitions($<$<CONFIG:Release,RelWithDebInfo>:_GLIBCXX_ASSERTIONS>)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|i[3-6]86")
        add_compile_options($<$<CONFIG:Release,RelWithDebInfo>:-fcf-protection=full>)
    endif()
    add_link_options($<$<CONFIG:Release,RelWithDebInfo>:-Wl,-z,relro,-z,now,-z,noexecstack>)
    add_link_options($<$<CONFIG:Release,RelWithDebInfo>:-pie>)
endif()

if(ENABLE_LTO AND CMAKE_BUILD_TYPE STREQUAL "Release")
    include(CheckIPOSupported)
    check_ipo_supported(RESULT _ipo_supported OUTPUT _ipo_error)
    if(_ipo_supported)
        set(CMAKE_INTERPROCEDURAL_OPTIMIZATION ON)
    else()
        message(STATUS "LTO requested but not supported: ${_ipo_error}")
    endif()
endif()

# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------
find_package(Qt6 REQUIRED COMPONENTS Core Network Sql Gui)
find_package(Curses REQUIRED)
find_package(Sodium REQUIRED)
find_package(MongoCxx REQUIRED)

# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------
file(GLOB_RECURSE SERVER_SOURCES CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/*.h"
)

add_executable(SynapSYS-Server ${SERVER_SOURCES})

target_include_directories(SynapSYS-Server PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CURSES_INCLUDE_DIRS}
)

target_compile_definitions(SynapSYS-Server PRIVATE
        SYNAPSYS_VERSION="${PROJECT_VERSION}")

target_link_libraries(SynapSYS-Server PRIVATE
        Qt6::Core
        Qt6::Network
        Qt6::Sql
        Qt6::Gui
        Sodium::sodium
        MongoCxx::mongocxx
        ${CURSES_LIBRARIES}
)

# Note: MariaDB/MySQL access goes through Qt's QMYSQL SQL driver plugin
# (QSqlDatabase::addDatabase("QMYSQL"), see UserDatabase.cpp) - there's no
# direct libmariadb/mysqlclient C API call anywhere in this codebase, so
# there's nothing to link here. The plugin is a *runtime* dependency
# instead (the libqt6sql6-mysql package on Debian/Ubuntu, or equivalent),
# and it's up to whoever deploys the tarball to make sure it's present.

# ---------------------------------------------------------------------------
# Optional dev tools (tools/idKeygen.cpp) - not part of the default build
# ---------------------------------------------------------------------------
if(BUILD_TOOLS)
    add_executable(idKeygen tools/idKeygen.cpp)
    target_link_libraries(idKeygen PRIVATE Sodium::sodium)
endif()

# ---------------------------------------------------------------------------
# idKeygen install
#
# idKeygen isn't optional in practice: SERVER_IDENTITY_SEED_B64 has to come
# from somewhere before the server will start, and this is that somewhere.
# It ships flat alongside SynapSYS-Server (see the main Install section
# below) rather than being left as a build-only artifact - the packaged
# tarball needs to be runnable on its own, not dependent on someone
# separately building tools/ themselves.
# ---------------------------------------------------------------------------
if(BUILD_TOOLS)
    install(TARGETS idKeygen RUNTIME DESTINATION .)
endif()

# ---------------------------------------------------------------------------
# Bundled read-only assets (default server icon, default user avatar)
#
# These ship as package data relative to the install prefix (see the
# install() rules below), and are loaded from disk at runtime by path (see
# ServerIcon.h's SERVER_ICON_PATH). The packaged env.example points
# SERVER_ICON_PATH at the installed copy. For local (non-packaged) builds
# we still copy them next to the binary so `cmake --build` +
# `./SynapSYS-Server` keeps working out of the box.
# ---------------------------------------------------------------------------
add_custom_command(TARGET SynapSYS-Server POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_directory
        ${CMAKE_SOURCE_DIR}/assets
        $<TARGET_FILE_DIR:SynapSYS-Server>/assets
        COMMENT "Copying assets"
)

add_custom_command(TARGET SynapSYS-Server POST_BUILD
        COMMAND ${CMAKE_COMMAND}
        -DSRC=${CMAKE_SOURCE_DIR}/packaging/linux/env.example
        -DDST=$<TARGET_FILE_DIR:SynapSYS-Server>/.env
        -P ${CMAKE_SOURCE_DIR}/cmake/SeedEnv.cmake
        COMMENT "Seeding a starter .env if there is not one already"
)

add_custom_command(TARGET SynapSYS-Server POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E echo ""
        COMMAND ${CMAKE_COMMAND} -E echo "=================================================="
        COMMAND ${CMAKE_COMMAND} -E echo "Remember to review/adjust .env in the build directory before running"
        COMMAND ${CMAKE_COMMAND} -E echo "=================================================="
)

# ---------------------------------------------------------------------------
# Install
#
# invite_codes.json and .env are both resolved as CWD-relative paths by the
# application (see dotenv.h and Server.cpp) rather than applicationDirPath(),
# so whoever extracts the tarball is expected to run the binary from
# wherever it landed. To make that the path of least resistance, everything
# installs flat into the package root instead of mimicking an FHS layout
# (usr/bin, etc/, ...) that only mattered when this doubled as a .deb
# payload - extract the tarball, cd into the one directory it makes, run
# the binary right there next to its .env.
# ---------------------------------------------------------------------------
install(TARGETS SynapSYS-Server RUNTIME DESTINATION .)

install(FILES assets/icon.png assets/user.png
        DESTINATION assets)

install(FILES packaging/linux/env.example
        DESTINATION .)

# AGPL-3.0 6 requires our own licence text to accompany the binary, and
# LGPLv3 4(b) requires the GPL and LGPL texts for Qt. ADDITIONAL_TERMS.md and
# TRADEMARKS.md ship too: both are referenced from --licenses output, and a
# licence that points at a file the package does not contain is no better than
# no licence at all.
install(FILES LICENSE
        ADDITIONAL_TERMS.md
        TRADEMARKS.md
        THIRD_PARTY_LICENSES.md
        DESTINATION .)
install(DIRECTORY LICENSES/ DESTINATION licenses)

# ---------------------------------------------------------------------------
# Packaging (CPack, .tar.gz only)
# ---------------------------------------------------------------------------
if(ENABLE_PACKAGING)
    include(Packaging)
endif()

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
option(SYNAPSYS_BUILD_TESTS "Build the unit test suite" ON)

if(SYNAPSYS_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()