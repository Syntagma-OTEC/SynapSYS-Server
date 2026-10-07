#include <QCoreApplication>
#include "network/Server.h"
#include "utils/dotenv.h"
#include "utils/FileLogger.h"
#include "services/FieldCipher.h"

#include <sodium.h>

#include <sys/resource.h>
#include <sys/stat.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

#include <cstdlib>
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
        if ((st.st_mode & (S_IRWXG | S_IRWXO)) == 0) return true;

        const char* allow = std::getenv("SYNAPSYS_ALLOW_SHARED_ENV");
        if (allow && std::strcmp(allow, "1") == 0) {
            std::cerr << "WARNING: " << path << " is readable by other users (mode "
                      << std::oct << (st.st_mode & 0777) << std::dec
                      << "), and it holds the server's secrets. Starting anyway, "
                         "because SYNAPSYS_ALLOW_SHARED_ENV=1.\n";
            return true;
        }

        std::cerr << "FATAL: " << path << " is readable by other users (mode "
                  << std::oct << (st.st_mode & 0777) << std::dec
                  << "), and it holds the identity seed, the data key and the database passwords.\n"
                     "       Run: chmod 600 " << path << "\n"
                     "       (or set SYNAPSYS_ALLOW_SHARED_ENV=1 in the environment if access is controlled otherwise)\n";
        return false;
    }
}

int main(int argc, char* argv[]) {
    // First, before anything secret is in memory.
    disableCoreDumps();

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
                << "  ncurses           X11-style License\n\n"
                << "Full texts: LICENSE, THIRD_PARTY_LICENSES.md and licenses/ "
                   "next to this binary.\n";
            return 0;
        }
    }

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

    // Checked here rather than left to the database to throw, so a server
    // started without the key says what to do instead of aborting.
    try {
        synapsys::services::FieldCipher::fromEnvironment();
    } catch (const std::exception& e) {
        std::cerr << "FATAL: " << e.what() << "\n";
        return 1;
    }

    int port = dotenv::config.get<int>("PORT", 1644);
    std::string deleteMode = dotenv::config.get<std::string>("MSG_DELETE_MODE", "soft");

    Server server(port);
    server.setHardDelete(deleteMode == "hard");

    return server.run(app);
}