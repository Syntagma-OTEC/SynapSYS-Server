/** @file DataExport.h @brief A member's data as a zip: what kExport decides, opened and readable, with a README saying what is where. */
#pragma once

#include <QIODevice>
#include <QJsonObject>
#include <QString>
#include <QtGlobal>

#include <cstdint>
#include <map>
#include <optional>
#include <string>

namespace synapsys::model { struct ServerContext; class User; }
namespace synapsys::zip { class ZipWriter; }

namespace synapsys::services {

    namespace dataexport { struct ExportRow; }

    /** @brief Builds one member's export; one per export, on a thread of its own (it reads every store page by page). */
    class DataExport {
    public:
        explicit DataExport(model::ServerContext& ctx) : ctx_(ctx) {}

        /** @brief The archive of @p userId's data onto @p out. @return false when a store failed; @p why says which. */
        bool write(uint64_t userId, QIODevice& out, QString* why = nullptr);

        /** @brief write() into a new private file in the exports folder, audited for @p actorId; sealed in sealedchunks records under @p sealKey if given. @return Its path, empty on failure. */
        std::string toFile(uint64_t userId, uint64_t actorId, QString* why = nullptr, const unsigned char* sealKey = nullptr);

    private:
        /** @brief What one row gave: how many, and what did not read. */
        struct Tally {
            qint64 count = 0;
            int failed = 0;     ///< Rows or documents failing their seal.
            int unopened = 0;   ///< Server-sealed values that did not open.
            int unreadable = 0; ///< Values the channel key did not open (a deleted channel).
        };

        Tally writeRow(const dataexport::ExportRow& row, zip::ZipWriter* zip);
        QJsonObject shaped(const dataexport::ExportRow& row, const QJsonObject& full, Tally& tally);
        std::optional<uint32_t> channelKey(const dataexport::ExportRow& row, const QJsonObject& full);
        QByteArray account(const model::User& user, zip::ZipWriter& zip);
        QByteArray readme(const model::User& user, const std::map<const dataexport::ExportRow*, Tally>& tallies, int invites);

        model::ServerContext& ctx_;
        uint64_t userId_ = 0;
        QString ownFp_;
        std::map<uint64_t, std::optional<uint32_t>> keys_;     ///< By channel id; none when the channel is gone.
        std::map<uint64_t, uint64_t> lookedUp_;                 ///< A channel by the id of the document naming it.
    };

}
