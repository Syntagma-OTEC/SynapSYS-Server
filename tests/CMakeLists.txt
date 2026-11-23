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

# Qt Gui only here, as a second decoder to check what the server's own image code writes.
find_package(Qt6 REQUIRED COMPONENTS Test Gui)

# Qt's test macros pass nothing to a variadic parameter, which Clang's
# -Wpedantic reports as a C++20 extension at every QTEST_MAIN and QVERIFY.
# Nothing to do about it in a test, so it is not reported in tests.
include(CheckCXXCompilerFlag)
check_cxx_compiler_flag(-Wno-variadic-macro-arguments-omitted SYNAPSYS_CXX_HAS_WNO_VARIADIC_OMITTED)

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
    if(SYNAPSYS_CXX_HAS_WNO_VARIADIC_OMITTED)
        target_compile_options(${name} PRIVATE -Wno-variadic-macro-arguments-omitted)
    endif()
    add_test(NAME ${name} COMMAND ${name})
endfunction()

# The files that must match the other repository byte for byte, checked against src/shared/SHA256SUMS.
add_test(NAME shared_manifest
         COMMAND ${CMAKE_COMMAND} -DROOT=${CMAKE_SOURCE_DIR} -P ${CMAKE_SOURCE_DIR}/src/shared/CheckManifest.cmake)

synapsys_add_test(tst_ratelimiter)        # header-only
synapsys_add_test(tst_invitecodeservice)  # header-only
synapsys_add_test(tst_authutils)          # header-only
synapsys_add_test(tst_usernamepolicy)     # header-only
synapsys_add_test(tst_modelbounds)        # header-only
synapsys_add_test(tst_docsaccess)         # header-only
synapsys_add_test(tst_keyedmutex)         # header-only
synapsys_add_test(tst_calendarperms)       # header-only
synapsys_add_test(tst_listrepeats)        # header-only
synapsys_add_test(tst_role)             # header-only
synapsys_add_test(tst_blockset)         # header-only
synapsys_add_test(tst_forward)          # header-only
synapsys_add_test(tst_template)         # header-only
synapsys_add_test(tst_framing)          # header-only
# Golden vectors for every signed transcript, byte-identical with the client repo.
synapsys_add_test(tst_transcripts)      # header-only
# Linked devices: the list's rules, its signature, which frames each state may send, a message's keys.
synapsys_add_test(tst_devicerules)      # header-only
# The sync log: entry sizes and shapes, once tags, the cap, compaction leases and commits, pins.
synapsys_add_test(tst_syncrules)        # header-only
# Recovery on any device: code wraps and the keyring wrap, verifier set ids and slots, admit tokens, the admitted publish.
synapsys_add_test(tst_coderules)        # header-only
# The key log's tree: leaf bytes, roots, inclusion and consistency proofs against independent vectors, signed heads.
synapsys_add_test(tst_keylog)           # header-only
synapsys_add_test(tst_fieldcipher ${CMAKE_SOURCE_DIR}/src/services/FieldCipher.cpp)
# What is kept of a credential, the known-device cookie, and how addresses are grouped for limits.
# Whether a SHOW GRANTS line lets the database user drop its tables, for Second Apoptosis.
synapsys_add_test(tst_dropgrant)          # header-only
# The seal on a MariaDB row: what it covers, and that only this server's key makes it.
# Plexus links (17g-1): aliases, fingerprints, addresses, the backoff, versions, the tie-break, the queue's rules, limits, the hello.
synapsys_add_test(tst_plexusdm)         # header-only
# DM calls across links (17g-4a): the TURN credential vector, the request head the host lets through, media addresses.
synapsys_add_test(tst_plexuscall)       # header-only
target_link_libraries(tst_plexuscall PRIVATE Qt6::Network)
# Plexus Hubs (17g-5): the signed messages against workbench/17G5-VECTORS.md, cards, acts, the item kinds read strictly.
synapsys_add_test(tst_plexushub)        # header-only
# Hub calls (17g-6c): the key sealed to a card's key, names, participants, rights.
synapsys_add_test(tst_plexushubcall)    # header-only
target_link_libraries(tst_plexushubcall PRIVATE Qt6::Network)
# Moving a hub (17g-6d): the signed move against workbench/17G6D-VECTORS.md, the former hosts' chain, counts, the copy's items.
synapsys_add_test(tst_plexushubmove)    # header-only (the store's structs; mongocxx headers only)
target_link_libraries(tst_plexushubmove PRIVATE Qt6::Network MongoCxx::mongocxx)
synapsys_add_test(tst_plexus ${CMAKE_SOURCE_DIR}/src/services/PlexusAddress.cpp ${CMAKE_SOURCE_DIR}/src/services/PlexusDialer.cpp)
target_link_libraries(tst_plexus PRIVATE Qt6::Network resolv)
synapsys_add_test(tst_rowseal ${CMAKE_SOURCE_DIR}/src/services/RowSeal.cpp ${CMAKE_SOURCE_DIR}/src/services/IntegrityAnchor.cpp ${CMAKE_SOURCE_DIR}/src/services/FieldCipher.cpp
                              ${CMAKE_SOURCE_DIR}/src/services/ServerKey.cpp)
target_link_libraries(tst_rowseal PRIVATE Qt6::Sql)
# The seal on a MongoDB document: what it covers, what a read may leave out, and the update operators' meanings.
synapsys_add_test(tst_docseal ${CMAKE_SOURCE_DIR}/src/services/DocSeal.cpp ${CMAKE_SOURCE_DIR}/src/services/IntegrityAnchor.cpp ${CMAKE_SOURCE_DIR}/src/services/FieldCipher.cpp
                              ${CMAKE_SOURCE_DIR}/src/services/ServerKey.cpp)
target_link_libraries(tst_docseal PRIVATE MongoCxx::mongocxx)
# The anchor's settling and sums: which journaled writes took a key where it is, and what a seal adds.
synapsys_add_test(tst_integrityanchor ${CMAKE_SOURCE_DIR}/src/services/IntegrityAnchor.cpp ${CMAKE_SOURCE_DIR}/src/services/FieldCipher.cpp
                                      ${CMAKE_SOURCE_DIR}/src/services/ServerKey.cpp)
synapsys_add_test(tst_credentialverifier ${CMAKE_SOURCE_DIR}/src/services/FieldCipher.cpp)
target_link_libraries(tst_credentialverifier PRIVATE Qt6::Network)
synapsys_add_test(tst_serverkey ${CMAKE_SOURCE_DIR}/src/services/ServerKey.cpp)
synapsys_add_test(tst_secondapoptosis ${CMAKE_SOURCE_DIR}/src/services/SecondApoptosis.cpp
                                       ${CMAKE_SOURCE_DIR}/src/services/ServerKey.cpp)
synapsys_add_test(tst_contentcipher ${CMAKE_SOURCE_DIR}/src/services/ContentCipher.cpp)
synapsys_add_test(tst_searchindex ${CMAKE_SOURCE_DIR}/src/services/SearchIndex.cpp ${CMAKE_SOURCE_DIR}/src/shared/NCCrypt.cpp)
synapsys_add_test(tst_plexushubsearch ${CMAKE_SOURCE_DIR}/src/services/PlexusHubSearch.cpp ${CMAKE_SOURCE_DIR}/src/services/SearchIndex.cpp
                  ${CMAKE_SOURCE_DIR}/src/shared/NCCrypt.cpp)
synapsys_add_test(tst_logincredential)  # header-only
synapsys_add_test(tst_gifsanitizer)     # header-only; Qt Gui only to check that what it keeps decodes
target_link_libraries(tst_gifsanitizer PRIVATE Qt6::Gui)
synapsys_add_test(tst_imageutils ${CMAKE_SOURCE_DIR}/src/utils/ImageUtils.cpp)
target_link_libraries(tst_imageutils PRIVATE Qt6::Gui PNG::PNG)
synapsys_add_test(tst_scheduler ${CMAKE_SOURCE_DIR}/src/services/Scheduler.cpp)
synapsys_add_test(tst_outboundqueue ${CMAKE_SOURCE_DIR}/src/network/OutboundQueue.cpp)
synapsys_add_test(tst_reflex ${CMAKE_SOURCE_DIR}/src/controller/reflexes/ReflexMatcher.cpp ${CMAKE_SOURCE_DIR}/src/controller/reflexes/ReflexValues.cpp)
synapsys_add_test(tst_reflexcontrol ${CMAKE_SOURCE_DIR}/src/services/ContentCipher.cpp)
synapsys_add_test(tst_reflexfuzz ${CMAKE_SOURCE_DIR}/src/controller/reflexes/ReflexMatcher.cpp)
synapsys_add_test(tst_callregistry ${CMAKE_SOURCE_DIR}/src/services/CallRegistry.cpp ${CMAKE_SOURCE_DIR}/src/services/LiveKit.cpp
        ${CMAKE_SOURCE_DIR}/src/services/VoiceRooms.cpp ${CMAKE_SOURCE_DIR}/src/services/WatchSessions.cpp)
target_link_libraries(tst_callregistry PRIVATE Qt6::Network)
