#[=======================================================================[
FindMongoCxx.cmake

Locates the MongoDB C++ driver (mongocxx + bsoncxx) and exposes it as two
imported targets: `MongoCxx::bsoncxx` and `MongoCxx::mongocxx`.

Resolution order:

  1. The driver's own CMake package (mongocxxConfig.cmake), which every
     release since 3.7 installs, distro packages and source builds alike.
     It carries the compile definitions and transitive libraries the
     driver was built with, which nothing else here can know.
  2. pkg-config (libmongocxx.pc / libbsoncxx.pc), for installs that ship
     only that. Its extra compile flags are kept.
  3. Manual search, hinted by MONGOCXX_ROOT_DIR (cache or environment
     variable), for installs that register with neither.

Result variables:
  MongoCxx_FOUND

Imported targets:
  MongoCxx::bsoncxx
  MongoCxx::mongocxx  (depends on MongoCxx::bsoncxx)
#]=======================================================================]

set(_mongocxx_hints ${MONGOCXX_ROOT_DIR} $ENV{MONGOCXX_ROOT_DIR})

# --- 1. The driver's own package -----------------------------------------
find_package(mongocxx CONFIG QUIET HINTS ${_mongocxx_hints})
find_package(bsoncxx CONFIG QUIET HINTS ${_mongocxx_hints})
foreach(_kind shared static)
    if(TARGET mongo::mongocxx_${_kind} AND TARGET mongo::bsoncxx_${_kind})
        if(NOT TARGET MongoCxx::bsoncxx)
            add_library(MongoCxx::bsoncxx INTERFACE IMPORTED)
            set_target_properties(MongoCxx::bsoncxx PROPERTIES
                INTERFACE_LINK_LIBRARIES mongo::bsoncxx_${_kind})
        endif()
        if(NOT TARGET MongoCxx::mongocxx)
            add_library(MongoCxx::mongocxx INTERFACE IMPORTED)
            set_target_properties(MongoCxx::mongocxx PROPERTIES
                INTERFACE_LINK_LIBRARIES "mongo::mongocxx_${_kind};MongoCxx::bsoncxx")
        endif()
        set(MongoCxx_FOUND TRUE)
        if(NOT MongoCxx_FIND_QUIETLY)
            message(STATUS "Found MongoCxx: mongocxx ${mongocxx_VERSION} (CMake package, ${_kind})")
        endif()
        return()
    endif()
endforeach()

# --- 2. pkg-config, 3. manual search ---------------------------------------
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
    pkg_check_modules(PC_BSONCXX QUIET libbsoncxx)
    pkg_check_modules(PC_MONGOCXX QUIET libmongocxx)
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
            INTERFACE_COMPILE_OPTIONS "${PC_BSONCXX_CFLAGS_OTHER}"
        )
    endif()
    if(NOT TARGET MongoCxx::mongocxx)
        add_library(MongoCxx::mongocxx UNKNOWN IMPORTED)
        set_target_properties(MongoCxx::mongocxx PROPERTIES
            IMPORTED_LOCATION "${MongoCxx_LIBRARY}"
            INTERFACE_INCLUDE_DIRECTORIES "${MongoCxx_INCLUDE_DIR}"
            INTERFACE_COMPILE_OPTIONS "${PC_MONGOCXX_CFLAGS_OTHER}"
            INTERFACE_LINK_LIBRARIES "MongoCxx::bsoncxx"
        )
    endif()
endif()

mark_as_advanced(BsonCxx_INCLUDE_DIR BsonCxx_LIBRARY MongoCxx_INCLUDE_DIR MongoCxx_LIBRARY)
