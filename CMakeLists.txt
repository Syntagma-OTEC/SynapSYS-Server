cmake_minimum_required(VERSION 3.21)
project(SynapSYS-Server
        VERSION 1.0.0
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

# ---------------------------------------------------------------------------
# Compiler warnings & hardening
#
# Warnings apply to every config. The hardening flags, and why each is there,
# are in cmake/Hardening.cmake; each one is checked against the toolchain, so
# GCC and Clang, glibc and musl, x86 and ARM all get what they support.
# ---------------------------------------------------------------------------
add_compile_options(-Wall -Wextra -Wpedantic)
include(Hardening)

# A driver or library installed outside the system's own directories
# (mongo-cxx-driver built from source into /usr/local/lib64, say, which
# Fedora does not search) stays findable from the installed binary.
set(CMAKE_INSTALL_RPATH_USE_LINK_PATH ON)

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
# 6.8 is the oldest Qt this is built and tested against.
find_package(Qt6 6.8 REQUIRED COMPONENTS Core Network Sql)

# Uploaded pictures are read and written again with libpng's simplified API
# (1.6.24 and later write to memory), not Qt Gui, which brings graphics
# libraries a server never uses.
find_package(PNG 1.6.24 REQUIRED)

# The wide-character ncurses: the console prints the server name, the MOTD
# and log lines as UTF-8, which the narrow library shows as M- escapes.
set(CURSES_NEED_NCURSES TRUE)
set(CURSES_NEED_WIDE TRUE)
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

# Everything but the entry point, built once: the server and the tests link it.
list(FILTER SERVER_SOURCES EXCLUDE REGEX "/src/main\\.cpp$")
add_library(synapsys_server_core STATIC ${SERVER_SOURCES})

target_include_directories(synapsys_server_core PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CURSES_INCLUDE_DIRS}
)

# The source of this very build, which the server names to every client (AGPL section 13); a nightly names its commit.
set(SYNAPSYS_SOURCE_REF "tag/v${PROJECT_VERSION}" CACHE STRING "This build in the project's repository: tag/<tag> or commit/<sha>")
target_compile_definitions(synapsys_server_core PUBLIC
        SYNAPSYS_VERSION="${PROJECT_VERSION}"
        SYNAPSYS_SOURCE_URL="https://git.syntagma.site/sashex/SynapSYS-Server/src/${SYNAPSYS_SOURCE_REF}")

target_link_libraries(synapsys_server_core PUBLIC
        Qt6::Core
        Qt6::Network
        Qt6::Sql
        PNG::PNG
        Sodium::sodium
        MongoCxx::mongocxx
        ${CURSES_LIBRARIES}
        # res_nquery and dn_expand, for the Plexus dialer's service record lookups (libc on newer glibc, a stub then).
        resolv
)

add_executable(SynapSYS-Server src/main.cpp)
target_link_libraries(SynapSYS-Server PRIVATE synapsys_server_core)

# Note: MariaDB/MySQL access goes through Qt's QMYSQL SQL driver plugin
# (QSqlDatabase::addDatabase("QMYSQL"), see UserDatabase.cpp) - there's no
# direct libmariadb/mysqlclient C API call anywhere in this codebase, so
# there's nothing to link here. The plugin is a *runtime* dependency
# instead (the libqt6sql6-mysql package on Debian/Ubuntu, or equivalent),
# and it's up to whoever deploys the tarball to make sure it's present.

# ---------------------------------------------------------------------------
# Bundled read-only assets (default server icon, default user avatar)
#
# These ship as package data relative to the install prefix (see the
# install() rules below), and are loaded from disk at runtime by path (see
# ServerProfile.cpp's SERVER_ICON_PATH). The packaged env.example points
# SERVER_ICON_PATH at the installed copy. For local (non-packaged) builds
# we still copy them next to the binary so `cmake --build` +
# `./SynapSYS-Server` keeps working out of the box.
# No COMMENTs on these: Ninja folds a POST_BUILD comment into the link step's one status line.
# ---------------------------------------------------------------------------
add_custom_command(TARGET SynapSYS-Server POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_directory
        ${CMAKE_SOURCE_DIR}/assets
        $<TARGET_FILE_DIR:SynapSYS-Server>/assets
)

add_custom_command(TARGET SynapSYS-Server POST_BUILD
        COMMAND ${CMAKE_COMMAND}
        -DSRC=${CMAKE_SOURCE_DIR}/packaging/linux/env.example
        -DDST=$<TARGET_FILE_DIR:SynapSYS-Server>/.env
        -P ${CMAKE_SOURCE_DIR}/cmake/SeedEnv.cmake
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

install(FILES assets/icon.png
        DESTINATION assets)

install(FILES packaging/linux/env.example
        DESTINATION .)

# Backup, restore and upgrade, run in this folder (README, "Backups, restore and upgrades").
install(PROGRAMS packaging/synapsys-ops.sh packaging/synapsys-backup packaging/synapsys-restore packaging/synapsys-upgrade
        DESTINATION .)

# The operator's manual: every .env setting, the console commands, roles and
# migrations. The package is meant to be run from where it is unpacked, so the
# manual belongs next to the binary it describes.
install(FILES README.md SECURITY.md
        DESTINATION .)

# AGPL-3.0 6 requires our own licence text to accompany the binary, and
# LGPLv3 4(b) requires the GPL and LGPL texts for Qt. ADDITIONAL_TERMS.md and
# TRADEMARKS.md ship too: both are referenced from --licenses output, and a
# licence that points at a file the package does not contain is no better than
# no licence at all.
install(FILES LICENSE
        docs/ADDITIONAL_TERMS.md
        docs/TRADEMARKS.md
        docs/THIRD_PARTY_LICENSES.md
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