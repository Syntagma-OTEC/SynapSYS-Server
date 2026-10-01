#[=======================================================================[
Hardening.cmake

Compiler and linker hardening for GCC and Clang, on glibc and musl alike.
Included from the top-level CMakeLists.txt, before any target exists.

Every flag is tried against the toolchain first and used only if it is
accepted, so an older compiler, another architecture or another linker
builds with what it can do instead of failing on what it cannot.

  every config   -Wformat -Werror=format-security, PIE, and on ELF
                 targets an 8 MiB default thread stack (see below)
  optimized      stack protector, stack clash protection, control-flow
                 protection (CET on x86, BTI/PAC on AArch64),
                 _FORTIFY_SOURCE=3, libstdc++ / libc++ assertions,
                 full RELRO, non-executable stack; on Windows ASLR + DEP
#]=======================================================================]

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    return()
endif()

include(CheckCXXCompilerFlag)
include(CheckLinkerFlag)
include(CheckPIESupported)

set(_synapsys_optimized "$<CONFIG:Release,RelWithDebInfo,MinSizeRel>")

# Adds each compile flag the compiler takes, for optimized builds only.
function(_synapsys_optimized_compile_flags)
    foreach(flag IN LISTS ARGN)
        string(MAKE_C_IDENTIFIER "SYNAPSYS_CXX_HAS${flag}" var)
        check_cxx_compiler_flag("${flag}" ${var})
        if(${var})
            add_compile_options("$<${_synapsys_optimized}:${flag}>")
        endif()
    endforeach()
endfunction()

# Adds a link flag if the linker takes it; OPTIMIZED limits it to optimized builds.
function(_synapsys_link_flag flag)
    string(MAKE_C_IDENTIFIER "SYNAPSYS_LD_HAS${flag}" var)
    check_linker_flag(CXX "${flag}" ${var})
    if(NOT ${var})
        return()
    endif()
    if("OPTIMIZED" IN_LIST ARGN)
        add_link_options("$<${_synapsys_optimized}:${flag}>")
    else()
        add_link_options("${flag}")
    endif()
endfunction()

add_compile_options(-Wformat -Werror=format-security)

# Position-independent everywhere, so ASLR applies to the executable itself
# and not only to the libraries it loads. CheckPIESupported is what makes
# CMake pass -pie when linking executables; setting the property alone only
# changes how objects are compiled.
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
check_pie_supported(OUTPUT_VARIABLE _synapsys_pie_output LANGUAGES CXX)
if(NOT CMAKE_CXX_LINK_PIE_SUPPORTED)
    message(STATUS "This linker cannot make PIE executables; building without")
endif()

_synapsys_optimized_compile_flags(
    -fstack-protector-strong
    -fstack-clash-protection
    -fcf-protection=full          # x86: rejected elsewhere, and skipped
    -mbranch-protection=standard  # AArch64: rejected elsewhere, and skipped
)

# Undefined first: several distributions' compilers predefine their own level,
# and redefining it is a warning in every file. Level 3 falls back to 2 on a C
# library or compiler that does not have it.
add_compile_options(
    "$<${_synapsys_optimized}:-U_FORTIFY_SOURCE>"
    "$<${_synapsys_optimized}:-D_FORTIFY_SOURCE=3>"
)

# Bounds checks in the standard library; each one ignores the other's macro.
add_compile_definitions(
    "$<${_synapsys_optimized}:_GLIBCXX_ASSERTIONS>"
    "$<${_synapsys_optimized}:_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST>"
)

if(WIN32)
    _synapsys_link_flag("-Wl,--dynamicbase" OPTIMIZED)
    _synapsys_link_flag("-Wl,--nxcompat" OPTIMIZED)
    _synapsys_link_flag("-Wl,--high-entropy-va" OPTIMIZED)
else()
    _synapsys_link_flag("-Wl,-z,relro,-z,now" OPTIMIZED)
    _synapsys_link_flag("-Wl,-z,noexecstack" OPTIMIZED)

    # musl gives every thread 128 KiB of stack unless the executable asks for
    # more, where glibc gives 8 MiB. Qt's thread pools, the reactor and the
    # libraries' own threads all take the default, and a 64 KiB read buffer
    # alone is half of musl's. This asks for glibc's size, which musl honours
    # (and caps at) and glibc ignores, so both behave the same. Every config:
    # a Debug build's frames are larger, not smaller.
    _synapsys_link_flag("-Wl,-z,stack-size=8388608")
endif()
