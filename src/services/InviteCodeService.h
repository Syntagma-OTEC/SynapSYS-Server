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
        /** @brief Loads the code file once; codes another process writes while the server runs are not seen. */
        explicit InviteCodeService(const QString& filePath = "invite_codes.json") : path(filePath) {
            load();
        }

        /** @brief Most codes that may wait unused at once; each is a way in, and the list goes to every inviter. */
        static constexpr int kMaxLive = 200;

        /** @brief Most one member may have waiting at once, so they cannot take every place in the pool. */
        static constexpr int kMaxLivePerCreator = 50;

        /**
         * @brief Mints a single-use code, redeemable for @p validForHours, and writes it to the file.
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
         * @brief Checks a code and, if valid and unused, marks it used, under one lock. @return Valid, or why not.
         * @param usedById The new account's user id; not its name, since names are personal data stored sealed and this file is not.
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
         * @brief Returns a consumed code to the pool, only to roll back a registration that failed after (name taken, hashing).
         *
         * Does nothing to a code not marked used, so a double rollback cannot resurrect anything.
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

        /** @brief Unlinks a deleted account from the codes it registered with; the codes stay used. */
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

        /** @brief pruneStale() for the hourly retention sweep, so old codes and the ids they name go even when no code is made. */
        void prune() {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto before = codes_.size();
            pruneStale();
            if (codes_.size() != before) save();
        }

        /** @brief Every code still on file, for the console. @return Copies, oldest first. */
        QVector<InviteCode> list() {
            std::lock_guard<std::mutex> lock(mutex_);
            return codes_;
        }

        /** @brief The codes that still register an account: unused and not expired. @return Copies, oldest first. */
        QVector<InviteCode> live() {
            std::lock_guard<std::mutex> lock(mutex_);
            const QDateTime now = QDateTime::currentDateTimeUtc();
            QVector<InviteCode> out;
            for (const auto& ic : codes_)
                if (!ic.used && ic.expiresAt >= now) out.push_back(ic);
            return out;
        }

        /** @return Who made the unused @p code (empty for the console), to decide who may withdraw it; nullopt if none. */
        std::optional<QString> creatorOf(const QString& code) {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto it = std::find_if(codes_.cbegin(), codes_.cend(),
                [&](const InviteCode& ic) { return ic.code == code && !ic.used; });
            if (it == codes_.cend()) return std::nullopt;
            return it->createdBy;
        }

        /**
         * @brief Withdraws an unredeemed code, such as one handed to the wrong person. @return false if none by that name.
         *
         * A used code stays: it records who registered with it, and revoking it would change nothing.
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
        QString path;

        /** @brief Every code, used and unused, until it is pruned. */
        QVector<InviteCode> codes_;

        /** @brief Guards codes_ and the file. */
        std::mutex mutex_;

        /** @brief A code like ABCD-EFGHJ: 9 characters of 32, so 45 bits, from the generator every secret uses. */
        static QString randomCode() {
            // No 0/O or 1/I: codes are read aloud and typed by hand.
            static const QString alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
            QString out;
            for (int i = 0; i < 9; ++i) {
                if (i == 4) out += '-';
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

            // Unused codes are credentials: owner-only from the first byte, and written whole then put in place,
            // so a crash part way never leaves a file with every code gone.
            QSaveFile f(path);
            if (!f.open(QIODevice::WriteOnly)) return;
            f.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
            f.write(QJsonDocument(arr).toJson(QJsonDocument::Compact));
            if (!f.commit()) qWarning() << "Could not save the invite codes to" << path;
        }

        /** @brief Drops codes expired over kRetentionDays ago, so the file stops growing. Call with the lock held. */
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