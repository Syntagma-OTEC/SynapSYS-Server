#include <QCoreApplication>
#include "src/network/Server.h"
#include "src/utils/dotenv.h"
#include "src/utils/FileLogger.h"
#include "src/security/ServerKeyStartup.h"
#include "src/security/StorageEraser.h"
#include "src/security/ApoptosisSwitch.h"

#include <sodium.h>

#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

#include <cstdlib>
#include <memory>
#include <cstring>

#if defined(__SANITIZE_ADDRESS__)
#define SYNAPSYS_UNDER_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define SYNAPSYS_UNDER_ASAN 1
#endif
#endif

namespace {
    /**
     * @brief Keeps the process's memory out of core files and away from debuggers.
     *
     * The identity seed and the data key, and every session key, live in this
     * process. A core file is a copy of all of it, written wherever the
     * system's core pattern says, often readable by more than this user.
     * Not dumpable also means another process of the same user cannot attach
     * to read it.
     *
     * Left alone under AddressSanitizer, whose leak checker attaches to the
     * process the same way a debugger would and fails when it may not.
     */
    void disableCoreDumps() {
        rlimit none{0, 0};
        ::setrlimit(RLIMIT_CORE, &none);
#if defined(__linux__) && !defined(SYNAPSYS_UNDER_ASAN)
        ::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
    }

    /**
     * @brief Refuses a .env that users other than this one can read.
     *
     * It holds the identity seed, the data key and the database passwords.
     * A container that mounts its secrets with wider permissions, and keeps
     * other users out some other way, can set
     * SYNAPSYS_ALLOW_SHARED_ENV=1 in the real environment to start anyway.
     *
     * @param path The file.
     * @return false if the server should not start.
     */
    bool envFileIsPrivate(const char* path) {
        struct stat st{};
        // A missing file is reported by the load that follows.
        if (::stat(path, &st) != 0) return true;

        // Not only unreadable by others: this user's own, and in a directory
        // nobody else can write to, where another user could have put one of
        // their own, with their seed and their database, in its place.
        struct stat here{};
        const bool othersRead = (st.st_mode & (S_IRWXG | S_IRWXO)) != 0;
        const bool notOurs = st.st_uid != ::geteuid();
        const bool sharedDir = ::stat(".", &here) == 0 && (here.st_mode & (S_IWGRP | S_IWOTH)) != 0;
        if (!othersRead && !notOurs && !sharedDir) return true;

        const char* why = othersRead ? "is readable by other users"
                        : notOurs    ? "belongs to another user"
                                     : "is in a directory other users can write to";

        const char* allow = std::getenv("SYNAPSYS_ALLOW_SHARED_ENV");
        if (allow && std::strcmp(allow, "1") == 0) {
            std::cerr << "WARNING: " << path << " " << why << " (mode "
                      << std::oct << (st.st_mode & 0777) << std::dec
                      << "), and it holds the server's secrets. Starting anyway, "
                         "because SYNAPSYS_ALLOW_SHARED_ENV=1.\n";
            return true;
        }

        std::cerr << "FATAL: " << path << " " << why << " (mode "
                  << std::oct << (st.st_mode & 0777) << std::dec
                  << "), and it holds the identity seed, the data key and the database passwords.\n"
                     "       Keep it as this user's own, mode 600, in a directory only this user can write to:\n"
                     "       chmod 600 " << path << "\n"
                     "       (or set SYNAPSYS_ALLOW_SHARED_ENV=1 in the environment if access is controlled otherwise)\n";
        return false;
    }

    /**
     * @brief Refuses to run as root.
     *
     * The server parses what anyone sends it, pictures included; whatever
     * goes wrong in that should not have the whole machine to go wrong in.
     * SYNAPSYS_ALLOW_ROOT=1 in the environment starts it anyway, for a
     * container that is itself the boundary.
     *
     * @return false if the server should not start.
     */
    bool notRoot() {
        if (::geteuid() != 0) return true;

        const char* allow = std::getenv("SYNAPSYS_ALLOW_ROOT");
        if (allow && std::strcmp(allow, "1") == 0) {
            std::cerr << "WARNING: running as root, because SYNAPSYS_ALLOW_ROOT=1.\n";
            return true;
        }

        std::cerr << "FATAL: the server will not run as root. Run it as a user of its own;\n"
                     "       docs/BUILD.md has an example service file. (SYNAPSYS_ALLOW_ROOT=1 starts it anyway.)\n";
        return false;
    }
}

int main(int argc, char* argv[]) {
    // First, before anything secret is in memory.
    disableCoreDumps();

    // Every file the server makes is its own alone, from the moment it
    // exists: the log, the invite codes, the console's secrets.
    ::umask(077);

    QCoreApplication app(argc, argv);

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--version" || arg == "-v") {
            std::cout << "SynapSYS-Server " << SYNAPSYS_VERSION << "\n";
            return 0;
        }

        if (arg == "--licenses") {
            std::cout
                << "SynapSYS-Server " << SYNAPSYS_VERSION << "\n"
                << "Copyright (c) 2026 Syntagma\n\n"
                << "Free software under the GNU Affero General Public License,\n"
                << "version 3 or later. There is NO WARRANTY, to the extent\n"
                << "permitted by law; see ADDITIONAL_TERMS.md.\n\n"
                << "Source: https://git.syntagma.site/sashex/SynapSYS-Server\n\n"
                << "Third-party components:\n"
                << "  Qt 6              LGPL v3 (dynamically linked, replaceable)\n"
                << "  libsodium         ISC License\n"
                << "  mongo-cxx-driver  Apache License 2.0\n"
                << "  libpng            PNG Reference Library License v2\n"
                << "  ncurses           X11-style License\n\n"
                << "Full texts: LICENSE, THIRD_PARTY_LICENSES.md and licenses/ "
                   "next to this binary.\n";
            return 0;
        }
    }

    if (!notRoot()) return 1;
    if (!envFileIsPrivate(".env")) return 1;

    if (!dotenv::config.load()) {
        std::cerr << "FATAL: Failed to load .env file\n";
        return 1;
    }

    // Before the server starts, so a failure during startup is in the file too.
    synapsys::utils::FileLogger::instance().configure(
        QString::fromStdString(dotenv::config.get<std::string>("LOG_FILE", "")),
        static_cast<qint64>(dotenv::config.get<int>("LOG_MAX_MB", 16)) * 1024 * 1024,
        dotenv::config.get<int>("LOG_KEEP", 5)
    );

    if (sodium_init() < 0) {
        std::cerr << "FATAL: libsodium could not be initialised\n";
        return 1;
    }

    {
        const std::string dropSetting = dotenv::config.get<std::string>("SECOND_APOPTOSIS_DROP", "off");
        if (!synapsys::services::apoptosis::parse(dropSetting)) {
            std::cerr << "FATAL: SECOND_APOPTOSIS_DROP must be on or off (got " << dropSetting << ")\n";
            return 1;
        }
    }

    // Before anything reads the databases or listens: the passphrase opens
    // the key everything stored encrypted is under.
    try {
        if (!synapsys::services::serverkey::unlockAtStart()) {
            if (synapsys::services::serverkey::firedAtStart()
                && synapsys::services::storageeraser::dropEnabled()) {
                // Duress: dropped, but never announced on screen.
                synapsys::services::storageeraser::eraseAll();
                }
            return 1;
        }
    } catch (const std::exception& e) {
        std::cerr << "FATAL: " << e.what() << "\n";
        return 1;
    }

    int port = dotenv::config.get<int>("PORT", 1644);
    std::string deleteMode = dotenv::config.get<std::string>("MSG_DELETE_MODE", "soft");

    // Its databases connect as it is built: a refusal there (wrong
    // credentials, no server, too many connections) is a message and a
    // clean exit, not std::terminate.
    std::unique_ptr<Server> server;
    try {
        server = std::make_unique<Server>(port);
    } catch (const std::exception& e) {
        std::cerr << "FATAL: " << e.what() << "\n";
        return 1;
    }
    server->setHardDelete(deleteMode == "hard");

    return server->run(app);
}