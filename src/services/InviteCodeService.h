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
#include <QDateTime>
#include <QRandomGenerator>
#include <mutex>
#include <algorithm>

namespace synapsys::services {

    struct InviteCode {
        QString code;
        QDateTime createdAt;
        QDateTime expiresAt;
        bool used = false;
        QString usedBy;
    };

    enum class InviteResult {
        Valid,
        NotFound,
        AlreadyUsed,
        Expired,
    };

    class InviteCodeService {
    public:
        explicit InviteCodeService(const QString& filePath = "invite_codes.json") : path(filePath) {
            load();
        }

        /** Generates a new single-use invite code, persists it, returns the code string. */
        QString generate(int validForHours = 72) {
            std::lock_guard<std::mutex> lock(mutex_);
            pruneStale();
            InviteCode ic;
            ic.code = randomCode();
            ic.createdAt = QDateTime::currentDateTimeUtc();
            ic.expiresAt = ic.createdAt.addSecs(validForHours * 3600);
            codes_.push_back(ic);
            save();
            return ic.code;
        }

        /**
         * Atomically checks a code, and if valid and unused, marks it used.
         * @return The specific reason for success/failure, so the caller can report accurately.
         */
        InviteResult validateAndConsume(const QString& code, const QString& usedByUsername) {
            std::lock_guard<std::mutex> lock(mutex_);
            for (auto& ic : codes_) {
                if (ic.code == code) {
                    if (ic.used) return InviteResult::AlreadyUsed;
                    if (QDateTime::currentDateTimeUtc() > ic.expiresAt) return InviteResult::Expired;
                    ic.used = true;
                    ic.usedBy = usedByUsername;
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

    private:
        QString path;
        QVector<InviteCode> codes_;
        std::mutex mutex_;

        static QString randomCode() {
            // Uppercase alnum, ambiguous characters (0/O, 1/I/L) excluded on purpose,
            // since these codes get read aloud or typed by hand.
            static const QString alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
            QString out;
            for (int i = 0; i < 9; ++i) {
                if (i == 4) out += '-';
                out += alphabet.at(QRandomGenerator::global()->bounded(alphabet.size()));
            }
            return out;
        }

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
                codes_.push_back(ic);
            }
        }

        void save() const {
            QJsonArray arr;
            for (const auto& ic : codes_) {
                QJsonObject o;
                o["code"]      = ic.code;
                o["createdAt"] = ic.createdAt.toString(Qt::ISODate);
                o["expiresAt"] = ic.expiresAt.toString(Qt::ISODate);
                o["used"]      = ic.used;
                o["usedBy"]    = ic.usedBy;
                arr.append(o);
            }
            QFile f(path);
            if (f.open(QIODevice::WriteOnly))
                f.write(QJsonDocument(arr).toJson(QJsonDocument::Compact));
        }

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