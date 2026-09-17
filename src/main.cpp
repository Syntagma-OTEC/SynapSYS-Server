#include <QCoreApplication>
#include "network/Server.h"
#include "utils/dotenv.h"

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
                << "Copyright (c) 2026 Syntagma. All rights reserved.\n\n"
                << "Third-party components:\n"
                << "  Qt 6              LGPL v3 (dynamically linked, replaceable)\n"
                << "  libsodium         ISC License\n"
                << "  mongo-cxx-driver  Apache License 2.0\n"
                << "  ncurses           X11-style License\n\n"
                << "Full texts: THIRD_PARTY_LICENSES.md and licenses/ next to "
                   "this binary.\n";
            return 0;
        }
    }

    if (!dotenv::config.load()) {
        std::cerr << "FATAL: Failed to load .env file\n";
        return 1;
    }

    int port = dotenv::config.get<int>("PORT", 1644);
    std::string deleteMode = dotenv::config.get<std::string>("MSG_DELETE_MODE", "soft");

    Server server(port);
    server.setHardDelete(deleteMode == "hard");

    return server.run(app);
}