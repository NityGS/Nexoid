#include "xbpsinstallhistory.h"

#include <QDateTime>
#include <QTemporaryDir>
#include <QtTest>

class TestXbpsInstallHistory : public QObject
{
    Q_OBJECT

private slots:
    void testRecordLoadRemoveAndPrune()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const QString path = temp.filePath(QStringLiteral("nexoid/xbps-installed.json"));

        QHash<QString, NexoidInstalledRecord> records = XbpsInstallHistory::load(path);
        QVERIFY(records.isEmpty());

        const QDateTime ts(QDate(2026, 12, 27), QTime(16, 10, 0));
        QVERIFY(XbpsInstallHistory::recordInstalled(
            records,
            {QStringLiteral("fastfetch"), QStringLiteral("btop"), QStringLiteral("ripgrep")},
            path,
            ts));
        QCOMPARE(records.size(), 3);

        QHash<QString, NexoidInstalledRecord> reloaded = XbpsInstallHistory::load(path);
        QCOMPARE(reloaded.size(), 3);
        QVERIFY(reloaded.contains(QStringLiteral("fastfetch")));
        QCOMPARE(reloaded.value(QStringLiteral("fastfetch")).installedAtIso, ts.toString(Qt::ISODate));
        QVERIFY(!XbpsInstallHistory::formatDisplayDate(reloaded.value(QStringLiteral("fastfetch")).installedAtIso).isEmpty());

        QVERIFY(XbpsInstallHistory::removePackages(reloaded, {QStringLiteral("btop")}, path));
        QCOMPARE(reloaded.size(), 2);
        QVERIFY(!reloaded.contains(QStringLiteral("btop")));

        // Simulate ripgrep being removed externally in terminal.
        const QSet<QString> liveInstalled = {QStringLiteral("fastfetch"), QStringLiteral("zsh")};
        QVERIFY(XbpsInstallHistory::pruneMissing(reloaded, liveInstalled, path));
        QCOMPARE(reloaded.size(), 1);
        QVERIFY(reloaded.contains(QStringLiteral("fastfetch")));
        QVERIFY(!reloaded.contains(QStringLiteral("ripgrep")));

        // Verify pruned state was persisted cleanly.
        const QHash<QString, NexoidInstalledRecord> finalLoaded = XbpsInstallHistory::load(path);
        QCOMPARE(finalLoaded.size(), 1);
        QVERIFY(finalLoaded.contains(QStringLiteral("fastfetch")));
    }
};

QTEST_MAIN(TestXbpsInstallHistory)
#include "tst_xbpsinstallhistory.moc"
