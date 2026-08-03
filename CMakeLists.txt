cmake_minimum_required(VERSION 3.21)
project(SynapSYS-Server
        VERSION 0.1.0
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
option(BUILD_TOOLS "Build the tools/ helper executables (e.g. idKeygen)" OFF)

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
    add_compile_options($<$<CONFIG:Release,RelWithDebInfo>:-fstack-protector-strong>)
    add_compile_definitions($<$<CONFIG:Release,RelWithDebInfo>:_FORTIFY_SOURCE=2>)
    add_link_options($<$<CONFIG:Release,RelWithDebInfo>:-Wl,-z,relro,-z,now>)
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
# instead (the libqt6sql6-mysql package on Debian/Ubuntu) - see the
# packaging section below and BUILD.md.

# ---------------------------------------------------------------------------
# Optional dev tools (tools/idKeygen.cpp) - not part of the default build
# ---------------------------------------------------------------------------
if(BUILD_TOOLS)
    add_executable(idKeygen tools/idKeygen.cpp)
    target_link_libraries(idKeygen PRIVATE Sodium::sodium)
endif()

# ---------------------------------------------------------------------------
# Bundled read-only assets (default server icon, default user avatar)
#
# These ship as read-only package data (/usr/share on Linux), not next to
# the binary - unlike the client's assets/, which are all embedded via a
# Qt resource file, these are loaded from disk at runtime by path (see
# ServerIcon.h's SERVER_ICON_PATH), so they need a real on-disk home. The
# packaged .env.example points SERVER_ICON_PATH at the installed copy.
# For local (non-packaged) builds we still copy them next to the binary so
# `cmake --build` + `./SynapSYS-Server` keeps working out of the box.
# ---------------------------------------------------------------------------
add_custom_command(TARGET SynapSYS-Server POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_directory
        ${CMAKE_SOURCE_DIR}/assets
        $<TARGET_FILE_DIR:SynapSYS-Server>/assets
        COMMENT "Copying assets"
)

add_custom_command(TARGET SynapSYS-Server POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
        ${CMAKE_SOURCE_DIR}/example-dotenv.txt
        $<TARGET_FILE_DIR:SynapSYS-Server>/.env
        COMMENT "Seeding a starter .env (edit before running)"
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
# application (see dotenv.h and Server.cpp) rather than applicationDirPath()
# - so, unlike the client, "next to the binary" is the wrong install target.
# The packaged systemd unit sets WorkingDirectory=/etc/synapsys-server so
# both land there; see packaging/linux/synapsys-server.service.
# ---------------------------------------------------------------------------
include(GNUInstallDirs)

install(TARGETS SynapSYS-Server RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

install(FILES assets/server_icon.png assets/user.png
        DESTINATION ${CMAKE_INSTALL_DATADIR}/${PROJECT_NAME}/assets)

install(FILES packaging/linux/env.example
        DESTINATION /etc/synapsys-server
        RENAME .env.example)

if(EXISTS ${CMAKE_SOURCE_DIR}/packaging/linux/synapsys-server.service)
    install(FILES packaging/linux/synapsys-server.service
            DESTINATION lib/systemd/system)
endif()

if(EXISTS ${CMAKE_SOURCE_DIR}/packaging/linux/synapsys-server.desktop)
    install(FILES packaging/linux/synapsys-server.desktop
            DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
endif()

if(EXISTS ${CMAKE_SOURCE_DIR}/assets/icon.png)
    install(FILES assets/icon.png
            DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/256x256/apps
            RENAME synapsys-server.png)
else()
    message(STATUS "assets/icon.png not present yet - desktop launcher icon will be missing until it's added")
endif()

# ---------------------------------------------------------------------------
# Packaging (CPack)
# ---------------------------------------------------------------------------
if(ENABLE_PACKAGING)
    include(Packaging)
endif()
