#[=======================================================================[
FindSodium.cmake

Locates libsodium and exposes it as the imported target `Sodium::sodium`.

Resolution order:
  1. vcpkg's `unofficial-sodium` config package (native Windows / vcpkg builds)
  2. pkg-config (native Linux, and MXE-style mingw sysroots that ship a
     cross pkg-config wrapper)
  3. Manual search using SODIUM_ROOT_DIR (cache var or env var) - for
     hand-built cross toolchains, e.g. a libsodium built via
     `./configure --host=x86_64-w64-mingw32 --prefix=$SODIUM_ROOT_DIR`

Result variables:
  Sodium_FOUND
  Sodium_INCLUDE_DIRS
  Sodium_LIBRARIES

Imported target:
  Sodium::sodium
#]=======================================================================]

# --- 1. vcpkg -----------------------------------------------------------
find_package(unofficial-sodium CONFIG QUIET)
if(unofficial-sodium_FOUND)
    if(NOT TARGET Sodium::sodium)
        add_library(Sodium::sodium ALIAS unofficial-sodium::sodium)
    endif()
    set(Sodium_FOUND TRUE)
    return()
endif()

# --- 2. pkg-config --------------------------------------------------------
find_package(PkgConfig QUIET)
if(PKG_CONFIG_FOUND)
    pkg_check_modules(PC_SODIUM QUIET libsodium)
endif()

# --- 3. Manual search -------------------------------------------------
set(_sodium_hints
    ${SODIUM_ROOT_DIR}
    $ENV{SODIUM_ROOT_DIR}
    ${PC_SODIUM_PREFIX}
)

find_path(Sodium_INCLUDE_DIR
    NAMES sodium.h
    HINTS ${_sodium_hints}
    PATH_SUFFIXES include
)

find_library(Sodium_LIBRARY
    NAMES sodium libsodium sodium.dll libsodium.dll.a
    HINTS ${_sodium_hints}
    PATH_SUFFIXES lib bin
)

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(Sodium
    REQUIRED_VARS Sodium_LIBRARY Sodium_INCLUDE_DIR
)

if(Sodium_FOUND AND NOT TARGET Sodium::sodium)
    add_library(Sodium::sodium UNKNOWN IMPORTED)
    set_target_properties(Sodium::sodium PROPERTIES
        IMPORTED_LOCATION "${Sodium_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${Sodium_INCLUDE_DIR}"
    )
endif()

mark_as_advanced(Sodium_INCLUDE_DIR Sodium_LIBRARY)
