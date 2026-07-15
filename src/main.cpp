#include <QCoreApplication>
#include "network/Server.h"
#include "utils/dotenv.h"

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);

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