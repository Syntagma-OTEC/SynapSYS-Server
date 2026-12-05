/** @file PlexusCommands.h @brief The console's /plexus: links with other servers and Plexus Hubs, as subcommand tables. */
#pragma once

#include <QStringList>

#include <string>

namespace synapsys::model { struct ServerContext; }

namespace synapsys::controller {

    class ConsoleController;

    /** @brief /plexus and /plexus hub; a subcommand typed wrong answers the usage line its table makes. */
    class PlexusCommands {
    public:
        PlexusCommands(ConsoleController& console, model::ServerContext& ctx) : console_(console), ctx_(ctx) {}

        /** @brief /plexus add, remove, pause, resume, approve, status, block-server, unblock-server, block-user, unblock-user, hub. */
        void run(const QStringList& args);

    private:
        /** @brief /plexus hub ...: Plexus Hubs hosted here and taken part in. */
        void hub(const QStringList& typed);
        /** @brief /plexus hub list: hubs hosted here, taken part in and invited to, with name, id, host and state. */
        void hubList();
        void log(const std::string& line);

        ConsoleController& console_;
        model::ServerContext& ctx_;
    };

}
