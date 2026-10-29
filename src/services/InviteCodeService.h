/**
 * @file InviteCodeService.h
 * @brief Generates and validates single-use registration invite codes.
 * @author SashexSRB
 */

#pragma once

#include <QString>
#include <QVector>
#include <QJsonDocument>
#include <QJsonArray>
#include <QJsonObject>
#include <QFile>
#include <QSaveFile>
#include <QDateTime>
#include <sodium.h>
#include <mutex>
#include <algorithm>
#include <optional>

namespace synapsys::services {

    struct InviteCode {
        QString code;
        QDateTime createdAt;
        QDateTime expiresAt;
        bool used = false;
        QString usedBy;       ///< User id of the account registered with it; empty once that account is gone.
        QString createdBy;    ///< User id of whoever made it; empty for the server console.
    };

    enum class InviteResult {
        Valid,
        NotFound,
        AlreadyUsed,
        Expired,
    };

    class InviteCodeService {
    public:
        /**
         * @brief Loads the code file, once, at construction.
         *
         * Nothing reloads it afterwards, so codes written by another process
         * while the server is running are not seen.
         *
         * @param filePath Where the codes are kept.
         */
        explicit InviteCodeService(const QString& filePath = "invite_codes.json") : path(filePath) {
            load();
        }

        /** @brief Most codes that may wait unused at once; each is a way in, and the list goes to every inviter. */
        static constexpr int kMaxLive = 200;

        /** @brief Most one member may have waiting at once, so they cannot take every place in the pool. */
        static constexpr int kMaxLivePerCreator = 50;

        /**
         * @brief Mints a single-use code and writes it to the file.
         * @param validForHours How long the code may be redeemed for.
         * @param createdBy User id of whoever asked; empty for the console.
         * @return The new code; empty when kMaxLive are already waiting, or kMaxLivePerCreator of @p createdBy's.
         */
        QString generate(int validForHours = 72, const QString& createdBy = QString()) {
            std::lock_guard<std::mutex> lock(mutex_);
            pruneStale();

            const QDateTime now = QDateTime::currentDateTimeUtc();
            const auto live = std::count_if(codes_.cbegin(), codes_.cend(),
                [&](const InviteCode& ic) { return !ic.used && ic.expiresAt >= now; });
            if (live >= kMaxLive) return {};

            // The console has the pool to itself; a member only their share of it.
            if (!createdBy.isEmpty()) {
                const auto mine = std::count_if(codes_.cbegin(), codes_.cend(),
                    [&](const InviteCode& ic) { return !ic.used && ic.expiresAt >= now && ic.createdBy == createdBy; });
                if (mine >= kMaxLivePerCreator) return {};
            }

            InviteCode ic;
            ic.code = randomCode();
            ic.createdAt = now;
            ic.expiresAt = ic.createdAt.addSecs(validForHours * 3600);
            ic.createdBy = createdBy;

            codes_.push_back(ic);
            save();
            return ic.code;
        }

        /**
         * Atomically checks a code, and if valid and unused, marks it used.
         * @param code The code, as typed.
         * @param usedById The user id the new account will have. An id rather
         *        than a name: names are personal data, stored sealed, and this
         *        file is not.
         * @return The specific reason for success/failure, so the caller can report accurately.
         */
        InviteResult validateAndConsume(const QString& code, const QString& usedById) {
            std::lock_guard<std::mutex> lock(mutex_);
            for (auto& ic : codes_) {
                if (ic.code == code) {
                    if (ic.used) return InviteResult::AlreadyUsed;
                    if (QDateTime::currentDateTimeUtc() > ic.expiresAt) return InviteResult::Expired;

                    ic.used = true;
                    ic.usedBy = usedById;
                    save();
                    return InviteResult::Valid;
                }
            }
            return InviteResult::NotFound;
        }

        /**
         * @brief Returns a consumed code to the unused pool.
         *
         * Only for rolling back a registration that failed after the code was consumed
         * (username taken, hashing fail). Deliberately not a general purpose "unuse".
         * It no-ops on a code that isn't currently marked unused, so a double rollback
         * can't resurrect anything.
         */
        void release(const QString& code) {
            std::lock_guard<std::mutex> lock(mutex_);
            for (auto& ic : codes_) {
                if (ic.code != code) continue;
                if (!ic.used) return;
                ic.used = false;
                ic.usedBy.clear();
                save();
                return;
            }
        }

        /**
         * @brief Forgets which codes an account was registered with.
         *
         * For a deleted account. The code stays used; only the link to the
         * account goes.
         *
         * @param userId The account's user id.
         */
        void forgetUser(const QString& userId) {
            std::lock_guard<std::mutex> lock(mutex_);
            bool changed = false;
            for (auto& ic : codes_) {
                if (ic.usedBy.isEmpty() || ic.usedBy != userId) continue;
                ic.usedBy.clear();
                changed = true;
            }
            if (changed) save();
        }

        /**
         * @brief Drops codes that expired long ago, and the account ids they name; see pruneStale().
         *
         * From the hourly retention sweep, so they go when their time is up
         * even when nobody makes a new code.
         */
        void prune() {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto before = codes_.size();
            pruneStale();
            if (codes_.size() != before) save();
        }

        /**
         * @brief Every code still on file, for the console.
         * @return Copies, oldest first.
         */
        QVector<InviteCode> list() {
            std::lock_guard<std::mutex> lock(mutex_);
            return codes_;
        }

        /**
         * @brief The codes that still register an account: unused and not expired.
         * @return Copies, oldest first.
         */
        QVector<InviteCode> live() {
            std::lock_guard<std::mutex> lock(mutex_);
            const QDateTime now = QDateTime::currentDateTimeUtc();
            QVector<InviteCode> out;
            for (const auto& ic : codes_)
                if (!ic.used && ic.expiresAt >= now) out.push_back(ic);
            return out;
        }

        /**
         * @brief Who made an unused code, for deciding whether someone may withdraw it.
         * @param code The code, as printed.
         * @return Nothing if there is no unused code by that name; else the creator's user id, empty for the console.
         */
        std::optional<QString> creatorOf(const QString& code) {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto it = std::find_if(codes_.cbegin(), codes_.cend(),
                [&](const InviteCode& ic) { return ic.code == code && !ic.used; });
            if (it == codes_.cend()) return std::nullopt;
            return it->createdBy;
        }

        /**
         * @brief Withdraws a code that has not been redeemed.
         *
         * For a code handed to the wrong person. A used code is left alone:
         * it records who registered with it, and revoking it changes nothing.
         *
         * @param code The code, as printed.
         * @return false if there is no unused code by that name.
         */
        bool revoke(const QString& code) {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto it = std::find_if(codes_.begin(), codes_.end(),
                [&](const InviteCode& ic) { return ic.code == code && !ic.used; });
            if (it == codes_.end()) return false;

            codes_.erase(it);
            save();
            return true;
        }

    private:
        /** @brief Where the codes are stored. */
        QString path;

        /** @brief Every code, used and unused, until it is pruned. */
        QVector<InviteCode> codes_;

        /** @brief Guards codes_ and the file. */
        std::mutex mutex_;

        /**
         * @brief Builds a random code.
         *
         * The alphabet leaves out characters that are read wrong aloud, since
         * these get dictated and typed by hand.
         *
         * @return A code in the form ABCD-EFGHJ.
         */
        static QString randomCode() {
            // Uppercase alnum, ambiguous characters (0/O, 1/I) excluded on purpose,
            // since these codes get read aloud or typed by hand.
            static const QString alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
            QString out;
            for (int i = 0; i < 9; ++i) {
                if (i == 4) out += '-';
                // The same generator as every other secret in the codebase.
                out += alphabet.at(static_cast<int>(randombytes_uniform(static_cast<uint32_t>(alphabet.size()))));
            }
            return out;
        }

        /** @brief Reads the code file. A missing file is not an error. */
        void load() {
            QFile f(path);
            if (!f.open(QIODevice::ReadOnly)) return;

            QJsonArray arr = QJsonDocument::fromJson(f.readAll()).array();
            for (const auto& v : arr) {
                QJsonObject o = v.toObject();
                InviteCode ic;
                ic.code      = o["code"].toString();
                ic.createdAt = QDateTime::fromString(o["createdAt"].toString(), Qt::ISODate);
                ic.expiresAt = QDateTime::fromString(o["expiresAt"].toString(), Qt::ISODate);
                ic.used      = o["used"].toBool();
                ic.usedBy    = o["usedBy"].toString();
                ic.createdBy = o["createdBy"].toString();
                codes_.push_back(ic);
            }

            // What expired long ago while the server was down goes now.
            const auto before = codes_.size();
            pruneStale();
            if (codes_.size() != before) save();
        }

        /** @brief Writes every code back to the file. Call with the lock held. */
        void save() const {
            QJsonArray arr;
            for (const auto& ic : codes_) {
                QJsonObject o;
                o["code"]      = ic.code;
                o["createdAt"] = ic.createdAt.toString(Qt::ISODate);
                o["expiresAt"] = ic.expiresAt.toString(Qt::ISODate);
                o["used"]      = ic.used;
                o["usedBy"]    = ic.usedBy;
                o["createdBy"] = ic.createdBy;
                arr.append(o);
            }

            // Unused codes are credentials: nobody else on the host reads them,
            // from the first byte. Written whole and then put in place, so a
            // crash part way never leaves a file with every code gone.
            QSaveFile f(path);
            if (!f.open(QIODevice::WriteOnly)) return;
            f.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
            f.write(QJsonDocument(arr).toJson(QJsonDocument::Compact));
            if (!f.commit()) qWarning() << "Could not save the invite codes to" << path;
        }

        /**
         * @brief Drops codes that expired long ago, so the file stops growing.
         *
         * Call with the lock held.
         */
        void pruneStale() {
            static constexpr int kRetentionDays = 30;
            const QDateTime cutoff = QDateTime::currentDateTimeUtc().addDays(-kRetentionDays);
            codes_.erase(
                std::remove_if(codes_.begin(), codes_.end(),
                    [&](const InviteCode& ic) { return ic.expiresAt < cutoff; }),
                codes_.end()
            );
        }
    };

}