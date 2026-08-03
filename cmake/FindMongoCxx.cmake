#[=======================================================================[
FindMongoCxx.cmake

Locates the MongoDB C++ driver (mongocxx + bsoncxx) and exposes it as two
imported targets: `MongoCxx::bsoncxx` and `MongoCxx::mongocxx`.

The mongo-cxx-driver's own CMake packaging has varied a lot across
versions/distros (some ship a proper CONFIG package with targets like
`mongo::mongocxx_shared`, others - notably most Linux distro packages -
only ship pkg-config files). Resolution order here:

  1. pkg-config (libmongocxx.pc / libbsoncxx.pc) - covers apt/dnf packages
     and most from-source installs with --prefix set up normally.
  2. Manual search, hinted by MONGOCXX_ROOT_DIR - matches this project's
     previous hardcoded layout (/usr/include/mongocxx/v_noabi,
     /usr/include/bsoncxx/v_noabi, /usr/lib), for installs that don't
     register with pkg-config at all.

Result variables:
  MongoCxx_FOUND

Imported targets:
  MongoCxx::bsoncxx
  MongoCxx::mongocxx  (depends on MongoCxx::bsoncxx)
#]=======================================================================]

find_package(PkgConfig QUIET)

set(_mongocxx_hints ${MONGOCXX_ROOT_DIR} $ENV{MONGOCXX_ROOT_DIR})

# --- bsoncxx --------------------------------------------------------------
if(PkgConfig_FOUND)
    pkg_check_modules(PC_BSONCXX QUIET libbsoncxx)
endif()

find_path(BsonCxx_INCLUDE_DIR
    NAMES bsoncxx/document/view.hpp
    HINTS ${_mongocxx_hints} ${PC_BSONCXX_INCLUDE_DIRS}
    PATH_SUFFIXES include/bsoncxx/v_noabi include/bsoncxx/v1 bsoncxx/v_noabi
)
find_library(BsonCxx_LIBRARY
    NAMES bsoncxx
    HINTS ${_mongocxx_hints} ${PC_BSONCXX_LIBRARY_DIRS}
    PATH_SUFFIXES lib lib64
)

# --- mongocxx ---------------------------------------------------------
if(PkgConfig_FOUND)
    pkg_check_modules(PC_MONGOCXX QUIET libmongocxx)
endif()

find_path(MongoCxx_INCLUDE_DIR
    NAMES mongocxx/client.hpp
    HINTS ${_mongocxx_hints} ${PC_MONGOCXX_INCLUDE_DIRS}
    PATH_SUFFIXES include/mongocxx/v_noabi include/mongocxx/v1 mongocxx/v_noabi
)
find_library(MongoCxx_LIBRARY
    NAMES mongocxx
    HINTS ${_mongocxx_hints} ${PC_MONGOCXX_LIBRARY_DIRS}
    PATH_SUFFIXES lib lib64
)

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(MongoCxx
    REQUIRED_VARS MongoCxx_LIBRARY MongoCxx_INCLUDE_DIR BsonCxx_LIBRARY BsonCxx_INCLUDE_DIR
)

if(MongoCxx_FOUND)
    if(NOT TARGET MongoCxx::bsoncxx)
        add_library(MongoCxx::bsoncxx UNKNOWN IMPORTED)
        set_target_properties(MongoCxx::bsoncxx PROPERTIES
            IMPORTED_LOCATION "${BsonCxx_LIBRARY}"
            INTERFACE_INCLUDE_DIRECTORIES "${BsonCxx_INCLUDE_DIR}"
        )
    endif()
    if(NOT TARGET MongoCxx::mongocxx)
        add_library(MongoCxx::mongocxx UNKNOWN IMPORTED)
        set_target_properties(MongoCxx::mongocxx PROPERTIES
            IMPORTED_LOCATION "${MongoCxx_LIBRARY}"
            INTERFACE_INCLUDE_DIRECTORIES "${MongoCxx_INCLUDE_DIR}"
            INTERFACE_LINK_LIBRARIES "MongoCxx::bsoncxx"
        )
    endif()
endif()

mark_as_advanced(BsonCxx_INCLUDE_DIR BsonCxx_LIBRARY MongoCxx_INCLUDE_DIR MongoCxx_LIBRARY)
