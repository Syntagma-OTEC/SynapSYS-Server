/**
 * @file ReflexRun.h
 * @brief A run under way, as the runner and the test run share it. Private to controller/reflexes.
 * @author SashexSRB
 */
#pragma once

#include "src/controller/reflexes/ReflexEngine.h"

#include <QHash>
#include <QJsonArray>
#include <QPair>
#include <QSet>
#include <QVector>

namespace synapsys::controller {

    /** @brief What a test run's "channel made" is: a stand-in, never a channel there is. */
    inline constexpr uint64_t kDryMade = 1ull << 62;

    /** @brief A run under way: what it has, where it is, and what it has done. */
    struct ReflexEngine::Run {
        uint64_t id = 0;              ///< The reflex.
        uint64_t runId = 0;           ///< In its history, and while it waits.
        model::reflex::Definition def;
        uint64_t saver = 0;
        QString persona;
        QString picture;
        Event event;
        model::reflex::Values values;
        QJsonObject reflexJson;
        int taken = 0;
        bool resumed = false;
        qint64 startedMs = 0;

        bool failed = false;
        QString failReason;
        QJsonObject failArgs;
        QJsonArray failStep;

        QVector<int> position;        ///< Index in each list, and the branch of each If entered.
        QJsonArray waitStep;          ///< Where it waits, kept as the wait is taken.
        qint64 dueMs = 0;             ///< When a run that waits carries on.

        uint64_t made = 0;            ///< The channel a Create channel step made in this run; "new" names it.

        QString markNote;             ///< A press: what a mark step says of the decision.
        bool marked = false;

        bool fromPost = false;        ///< A press or a pick: what it meets fails this run only, never pauses the reflex.
        bool syncLater = false;       ///< Role changes are told to the member once, after the run (a pick).
        QSet<uint64_t> rolesChanged;  ///< Whose roles a run with syncLater changed.

        bool dry = false;
        QJsonArray report;            ///< A dry run's account, line by line.
        QHash<QPair<uint64_t, uint64_t>, reflexes::ValueStore::Entry> overlay;   ///< A dry run's values as it changed them.
        QHash<uint64_t, QString> names;      ///< Members named in top lists this run, made safe: each looked up once.
    };
}
