/**
 * @file tst_calendarperms.cpp
 * @brief What a calendar leaves of the messaging permissions: its events' discussions are threads of it.
 * @author SashexSRB
 */

#include <QtTest>
#include "src/model/ChannelType.h"
#include "src/model/Role.h"

using namespace synapsys::model;

class TestCalendarPerms : public QObject {
    Q_OBJECT

    static quint64 all() { return SendMessages | AttachFiles | ManageMessages | PinMessages | MentionEveryone; }

private slots:
    void aCalendarKeepsWhatModeratingADiscussionTakes() {
        const quint64 left = permissionsIn(ChannelType::Calendar, all());
        QVERIFY(hasPermission(left, SendMessages));
        QVERIFY(hasPermission(left, ManageMessages));
        QVERIFY(hasPermission(left, AttachFiles));

        // Pinning and pinging everyone stay out of it.
        QVERIFY(!hasPermission(left, PinMessages));
        QVERIFY(!hasPermission(left, MentionEveryone));
    }

    void aSchedulingChannelStillOnlySends() {
        const quint64 left = permissionsIn(ChannelType::Scheduling, all());
        QVERIFY(hasPermission(left, SendMessages));
        QVERIFY(!hasPermission(left, ManageMessages));
        QVERIFY(!hasPermission(left, AttachFiles));
    }

    void aListIsUnchanged() {
        const quint64 left = permissionsIn(ChannelType::List, all());
        QVERIFY(hasPermission(left, ManageMessages));
        QVERIFY(!hasPermission(left, PinMessages));
    }
};

QTEST_APPLESS_MAIN(TestCalendarPerms)
#include "tst_calendarperms.moc"
