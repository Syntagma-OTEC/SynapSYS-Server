# Seeds a starter .env next to the binary, and only if there is not one there
# already.
#
# copy_if_different copies whenever the contents differ, which is true the
# moment anyone edits the file, so every rebuild silently replaced real
# credentials with the example ones.
#
# Expects SRC and DST on the command line.

if(EXISTS "${DST}")
    message(STATUS "Keeping the existing .env at ${DST}")
else()
    file(COPY_FILE "${SRC}" "${DST}")
    message(STATUS "Seeded a starter .env at ${DST} (edit before running)")
endif()