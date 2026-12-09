# ---------------------------------------------------------------------------
# Unit tests
#
# Each test is its own executable, so a crash in one cannot take the rest of the suite down; all link the server core.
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

# Registers <name>.cpp as a test executable linked against the server's core library.
function(synapsys_add_test name)
    add_executable(${name} ${name}.cpp)
    target_include_directories(${name} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})   # for fixture .inc files
    target_link_libraries(${name} PRIVATE Qt6::Test synapsys_server_core)
    if(SYNAPSYS_CXX_HAS_WNO_VARIADIC_OMITTED)
        target_compile_options(${name} PRIVATE -Wno-variadic-macro-arguments-omitted)
    endif()
    add_test(NAME ${name} COMMAND ${name})
endfunction()

# The files that must match the other repository byte for byte, checked against src/shared/SHA256SUMS.
add_test(NAME shared_manifest
         COMMAND ${CMAKE_COMMAND} -DROOT=${CMAKE_SOURCE_DIR} -P ${CMAKE_SOURCE_DIR}/src/shared/CheckManifest.cmake)

synapsys_add_test(tst_ratelimiter)
synapsys_add_test(tst_limiterdefaults)
synapsys_add_test(tst_accountdata)
# The shared zip writer of the data export, and its reader.
synapsys_add_test(tst_zip)
synapsys_add_test(tst_admission)
synapsys_add_test(tst_wirestrings)
synapsys_add_test(tst_auditactions)
synapsys_add_test(tst_schemarule)
synapsys_add_test(tst_invitecodeservice)
synapsys_add_test(tst_authutils)
synapsys_add_test(tst_usernamepolicy)
synapsys_add_test(tst_modelbounds)
synapsys_add_test(tst_docsaccess)
synapsys_add_test(tst_keyedmutex)
synapsys_add_test(tst_calendarperms)
synapsys_add_test(tst_listrepeats)
synapsys_add_test(tst_role)
synapsys_add_test(tst_blockset)
synapsys_add_test(tst_forward)
synapsys_add_test(tst_template)
synapsys_add_test(tst_framing)
# Golden vectors for every signed transcript, byte-identical with the client repo.
synapsys_add_test(tst_transcripts)
# Linked devices: the list's rules, its signature, which frames each state may send, a message's keys.
synapsys_add_test(tst_devicerules)
# The sync log: entry sizes and shapes, once tags, the cap, compaction leases and commits, pins.
synapsys_add_test(tst_syncrules)
# Recovery on any device: code wraps and the keyring wrap, verifier set ids and slots, admit tokens, the admitted publish.
synapsys_add_test(tst_coderules)
# The key log's tree: leaf bytes, roots, inclusion and consistency proofs against independent vectors, signed heads.
synapsys_add_test(tst_keylog)
synapsys_add_test(tst_fieldcipher)
synapsys_add_test(tst_connectionguard)
synapsys_add_test(tst_mediaalbums)
synapsys_add_test(tst_boundedjson)
synapsys_add_test(tst_keypurposes)
synapsys_add_test(tst_keywipes)
synapsys_add_test(tst_sealfiles)
# What is kept of a credential, the known-device cookie, and how addresses are grouped for limits.
# Whether a SHOW GRANTS line lets the database user drop its tables, for Second Apoptosis.
synapsys_add_test(tst_dropgrant)
# The seal on a MariaDB row: what it covers, and that only this server's key makes it.
# Plexus links (17g-1): aliases, fingerprints, addresses, the backoff, versions, the tie-break, the queue's rules, limits, the hello.
synapsys_add_test(tst_plexusdm)
# DM calls across links (17g-4a): the TURN credential vector, the request head the host lets through, media addresses.
synapsys_add_test(tst_plexuscall)
# Plexus Hubs (17g-5): the signed messages against workbench/17G5-VECTORS.md, cards, acts, the item kinds read strictly.
synapsys_add_test(tst_plexushub)
# Hub calls (17g-6c): the key sealed to a card's key, names, participants, rights.
synapsys_add_test(tst_plexushubcall)
# Moving a hub (17g-6d): the signed move against workbench/17G6D-VECTORS.md, the former hosts' chain, counts, the copy's items.
synapsys_add_test(tst_plexushubmove)
synapsys_add_test(tst_plexus)
synapsys_add_test(tst_rowseal)
# The seal on a MongoDB document: what it covers, what a read may leave out, and the update operators' meanings.
synapsys_add_test(tst_docseal)
# The anchor's settling and sums: which journaled writes took a key where it is, and what a seal adds.
synapsys_add_test(tst_integrityanchor)
synapsys_add_test(tst_credentialverifier)
synapsys_add_test(tst_serverkey)
synapsys_add_test(tst_backupseal)
synapsys_add_test(tst_secondapoptosis)
synapsys_add_test(tst_contentcipher)
synapsys_add_test(tst_searchindex)
synapsys_add_test(tst_plexushubsearch)
synapsys_add_test(tst_logincredential)
synapsys_add_test(tst_gifsanitizer)  # Qt Gui only to check that what it keeps decodes
target_link_libraries(tst_gifsanitizer PRIVATE Qt6::Gui)
synapsys_add_test(tst_imageutils)
target_link_libraries(tst_imageutils PRIVATE Qt6::Gui)
synapsys_add_test(tst_scheduler)
synapsys_add_test(tst_outboundqueue)
synapsys_add_test(tst_reflex)
synapsys_add_test(tst_reflexcontrol)
synapsys_add_test(tst_reflexfuzz)
synapsys_add_test(tst_callregistry)
