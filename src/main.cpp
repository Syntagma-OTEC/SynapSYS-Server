#include <QCoreApplication>
#include "network/Server.h"
#include "utils/dotenv.h"
#include "utils/FileLogger.h"
#include "services/FieldCipher.h"

#include <sodium.h>

int main(int argc, char* argv[]) {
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
    // upgraded without the key says what to do instead of aborting.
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