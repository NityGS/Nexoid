#include "maintenancedb.h"
#include "maintenanceengine.h"

#include <QDir>
#include <QFile>
#include <QTemporaryDir>
#include <QtTest/QTest>

#include <atomic>
#include <memory>

class TestMaintenanceEngine : public QObject
{
    Q_OBJECT

private slots:
    void formatBytesFormatting();
    void detectRootFsTypes();
    void classifyXbpsPkgdbWithExclusions();
    void analyzeLogBatchSuppressesAndDeduplicates();
    void parseXbpsAndFlatpakStreams();
    void removePathContentsDryRunAndReal();
    void detectInstalledKernelsDynamic();
    void parseUnconfiguredXbpsPackagesDetection();
    void rollbackSectionDeltaClearsStaleErrorsAndExclusions();
    void runGpuModeSmokeAndCancel();
};

void TestMaintenanceEngine::formatBytesFormatting()
{
    QCOMPARE(MaintenanceEngine::formatBytes(0), QStringLiteral("0 B"));
    QCOMPARE(MaintenanceEngine::formatBytes(512), QStringLiteral("512 B"));
    QCOMPARE(MaintenanceEngine::formatBytes(2048), QStringLiteral("2.0 KiB"));
    QCOMPARE(MaintenanceEngine::formatBytes(5LL * 1024 * 1024), QStringLiteral("5.0 MiB"));
}

void TestMaintenanceEngine::detectRootFsTypes()
{
    const QString btrfsMounts = QStringLiteral("/dev/nvme0n1p2 / btrfs rw,noatime,compress=zstd:3 0 0\n");
    QCOMPARE(MaintenanceEngine::detectRootFsType(btrfsMounts), QStringLiteral("btrfs"));

    const QString ext4Mounts = QStringLiteral("proc /proc proc rw 0 0\n/dev/sda2 / ext4 rw,relatime 0 0\n");
    QCOMPARE(MaintenanceEngine::detectRootFsType(ext4Mounts), QStringLiteral("ext4"));
}

void TestMaintenanceEngine::classifyXbpsPkgdbWithExclusions()
{
    MaintenanceDatabase db;
    MaintenanceExclusion rtkitExcl;
    rtkitExcl.scope = ExclusionScope::Xbps;
    rtkitExcl.matchType = ExclusionMatchType::Contains;
    rtkitExcl.pattern = QStringLiteral("/etc/sv/rtkit/run");
    QVERIFY(!db.addManualExclusion(rtkitExcl, QString()).isEmpty());

    const QStringList lines = {
        QStringLiteral("ERROR: rtkit: hash mismatch for /etc/sv/rtkit/run."),
        QStringLiteral("ERROR: rtkit: files check FAILED."),
        QStringLiteral("ERROR: brokenpkg: missing file /usr/bin/missing."),
        QStringLiteral("ERROR: brokenpkg: files check FAILED."),
    };

    QStringList realIssues;
    QStringList excludedLines;
    QSet<QString> excludedPkgs;
    QHash<QString, int> hits;
    QHash<QString, QString> samples;

    MaintenanceEngine::classifyXbpsPkgdbOutput(
        lines, db, &realIssues, &excludedLines, &excludedPkgs, &hits, &samples);

    // rtkit file + its deferred summary must be suppressed; brokenpkg + its summary must stay real
    QCOMPARE(realIssues.size(), 2);
    QVERIFY(realIssues.first().contains(QStringLiteral("brokenpkg")));
    QCOMPARE(excludedLines.size(), 2);
    QVERIFY(excludedPkgs.contains(QStringLiteral("rtkit")));
    QCOMPARE(hits.size(), 1);
}

void TestMaintenanceEngine::analyzeLogBatchSuppressesAndDeduplicates()
{
    MaintenanceDatabase db;
    MaintenanceExclusion userExcl;
    userExcl.scope = ExclusionScope::Log;
    userExcl.matchType = ExclusionMatchType::Contains;
    userExcl.pattern = QStringLiteral("harmless-board-sensor");
    QVERIFY(!db.addManualExclusion(userExcl, QString()).isEmpty());

    const QStringList lines = {
        QStringLiteral("[1.000] kern.warn: [UFW BLOCK] IN=eth0 OUT= SRC=10.0.0.1"),
        QStringLiteral("[2.000] harmless-board-sensor warning ignored"),
        QStringLiteral("[2.500] kern.info: [UFW BLOCK] harmless info should not count as excluded"),
        QStringLiteral("[3.000] nvme0: I/O error on sector 1234"),
        QStringLiteral("[4.000] nvme0: I/O error on sector 1234"),
        QStringLiteral("[5.000] thermal warning cpu throttling"),
    };

    QHash<QString, QPair<QString, int>> realErrs;
    QStringList realErrOrder;
    QHash<QString, QPair<QString, int>> realWarns;
    QStringList realWarnOrder;
    int suppressed = 0;
    QHash<QString, int> hits;
    QHash<QString, QString> samples;
    QVector<MaintenanceEngine::ExcludedLogItem> excludedItems;

    MaintenanceEngine::analyzeLogBatch(QStringLiteral("dmesg"),
                                       lines,
                                       QString(),
                                       db,
                                       realErrs,
                                       realErrOrder,
                                       realWarns,
                                       realWarnOrder,
                                       suppressed,
                                       hits,
                                       samples,
                                       &excludedItems);

    QCOMPARE(suppressed, 2);
    QCOMPARE(excludedItems.size(), 2);
    QCOMPARE(realErrOrder.size(), 1);
    QCOMPARE(realErrs.value(realErrOrder.first()).second, 2);
    QCOMPARE(realWarnOrder.size(), 1);
}

void TestMaintenanceEngine::parseXbpsAndFlatpakStreams()
{
    QSet<QString> seenDl, seenPlanned;
    QStringList planned;
    const QStringList x1 = MaintenanceEngine::parseXbpsStreamLine(
        QStringLiteral("firefox update 135.0_1 136.0_1 85MB"), seenDl, seenPlanned, planned, false);
    QCOMPARE(x1.size(), 1);
    QVERIFY(x1.first().contains(QStringLiteral("135.0_1 → 136.0_1")));
    QCOMPARE(planned, QStringList{QStringLiteral("firefox")});

    QHash<QString, QPair<QString, QString>> ops;
    QSet<QString> ep, eprog, edone;
    const QStringList f1 = MaintenanceEngine::parseFlatpakStreamLine(
        QStringLiteral("1. org.mozilla.firefox stable u flathub 70.0 MB"), ops, ep, eprog, edone, false);
    QCOMPARE(f1.size(), 1);
    QVERIFY(f1.first().contains(QStringLiteral("org.mozilla.firefox")));
}

void TestMaintenanceEngine::removePathContentsDryRunAndReal()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());

    const QString sub = tmp.filePath(QStringLiteral("cache"));
    QVERIFY(QDir().mkpath(sub));
    const QString f1 = sub + QStringLiteral("/blob.bin");
    QFile f(f1);
    QVERIFY(f.open(QIODevice::WriteOnly));
    f.write(QByteArray(4096, 'x'));
    f.close();

    // Dry run keeps file intact
    const auto dry = MaintenanceEngine::removePathContents(sub, 0, true);
    QCOMPARE(dry.first, 4096);
    QCOMPARE(dry.second, 1);
    QVERIFY(QFile::exists(f1));

    // Real run deletes contents cleanly
    const auto real = MaintenanceEngine::removePathContents(sub, 0, false);
    QCOMPARE(real.first, 4096);
    QCOMPARE(real.second, 1);
    QVERIFY(!QFile::exists(f1));
}

void TestMaintenanceEngine::detectInstalledKernelsDynamic()
{
    const QString xbpsList = QStringLiteral(
        "ii linux6.18-6.18.71_1           Linux kernel and modules (6.18 series)\n"
        "ii linux6.18-headers-6.18.71_1   Linux kernel headers\n"
        "ii linux6.12-6.12.22_1           Linux kernel and modules (6.12 LTS)\n"
        "ii linux-firmware-20260101_1     Binary firmware blobs\n"
        "ii linux-base-20230529_1         Linux base system\n");

    const QStringList modDirs = {
        QStringLiteral("6.12.22_1"),
        QStringLiteral("6.18.71_1"),
        QStringLiteral("6.18.60_1"), // older revision in /lib/modules should fall back to dracut
        QStringLiteral("6.19.0-custom"),
    };
    const QStringList bootFiles = {
        QStringLiteral("vmlinuz-6.18.71_1"),
        QStringLiteral("vmlinuz-6.12.22_1"),
    };

    const QVector<InstalledKernelInfo> kernels = MaintenanceEngine::detectInstalledKernelsFromData(
        QStringLiteral("6.12.22_1"), modDirs, bootFiles, xbpsList, true, true);

    QCOMPARE(kernels.size(), 4);
    // Running kernel MUST be first even though 6.19/6.18 are newer
    QCOMPARE(kernels[0].kver, QStringLiteral("6.12.22_1"));
    QVERIFY(kernels[0].isRunning);
    QCOMPARE(kernels[0].xbpsPackage, QStringLiteral("linux6.12"));
    QCOMPARE(kernels[0].commandDisplay, QStringLiteral("xbps-reconfigure -f linux6.12"));

    // Remaining sorted newest first: 6.19.0-custom -> 6.18.71_1 -> 6.18.60_1
    QCOMPARE(kernels[1].kver, QStringLiteral("6.19.0-custom"));
    QVERIFY(kernels[1].xbpsPackage.isEmpty());
    QCOMPARE(kernels[1].commandDisplay, QStringLiteral("dracut --force --kver 6.19.0-custom"));

    QCOMPARE(kernels[2].kver, QStringLiteral("6.18.71_1"));
    QCOMPARE(kernels[2].xbpsPackage, QStringLiteral("linux6.18"));
    QCOMPARE(kernels[2].commandDisplay, QStringLiteral("xbps-reconfigure -f linux6.18"));

    QCOMPARE(kernels[3].kver, QStringLiteral("6.18.60_1"));
    QVERIFY(kernels[3].xbpsPackage.isEmpty());
    QCOMPARE(kernels[3].commandDisplay, QStringLiteral("dracut --force --kver 6.18.60_1"));
}

void TestMaintenanceEngine::parseUnconfiguredXbpsPackagesDetection()
{
    const QString out = QStringLiteral(
        "ii bash-5.2.37_1         GNU Bourne Again Shell\n"
        "uu linux6.18-6.18.71_1   Linux kernel (unpacked, needs reconfigure)\n"
        "hr foo-1.0_1             Half-removed package\n");
    const QStringList bad = MaintenanceEngine::parseUnconfiguredXbpsPackages(out);
    QCOMPARE(bad.size(), 2);
    QVERIFY(bad[0].contains(QStringLiteral("linux6.18-6.18.71_1")));
    QVERIFY(bad[1].contains(QStringLiteral("foo-1.0_1")));
}

void TestMaintenanceEngine::rollbackSectionDeltaClearsStaleErrorsAndExclusions()
{
    MaintenanceSummary s;
    s.okCount = 12;
    s.warnCount = 1;
    s.critCount = 1;
    s.excludedXbpsCount = 2;
    s.excludedLogCount = 5;
    s.exclusionHits.insert(QStringLiteral("xbps-rule"), 2);
    s.exclusionHits.insert(QStringLiteral("log-rule"), 5);
    s.exclusionSamples.insert(QStringLiteral("xbps-rule"), QStringLiteral("ERROR: rtkit: ..."));
    s.exclusionSamples.insert(QStringLiteral("log-rule"), QStringLiteral("[socklog/errors] old error"));
    s.exclusionSampleLists.insert(QStringLiteral("xbps-rule"), {QStringLiteral("ERROR: rtkit: ...")});
    s.exclusionSampleLists.insert(QStringLiteral("log-rule"), {QStringLiteral("[socklog/errors] old error")});
    s.suppressedFindings.append(
        {QStringLiteral("XBPS Integrity & Package Cache"),
         MaintenanceLevel::Crit,
         QStringLiteral("ERROR: rtkit: ..."),
         QStringLiteral("ERROR: rtkit: ..."),
         ExclusionScope::Xbps,
         QStringLiteral("xbps-rule")});
    s.suppressedFindings.append(
        {QStringLiteral("Smart Log Analysis (dmesg + socklog)"),
         MaintenanceLevel::Crit,
         QStringLiteral("[socklog/errors] old error"),
         QStringLiteral("old error"),
         ExclusionScope::Log,
         QStringLiteral("log-rule")});

    MaintenanceSectionDelta logDelta;
    logDelta.sectionTitle = QStringLiteral("Smart Log Analysis (dmesg + socklog)");
    logDelta.okCount = 1;
    logDelta.warnCount = 1;
    logDelta.critCount = 1;
    logDelta.excludedLogCount = 5;
    logDelta.exclusionHits.insert(QStringLiteral("log-rule"), 5);

    MaintenanceEngine::rollbackSectionDelta(s, logDelta);

    // Pre-cleanup log section errors/warnings/exclusions are gone, while XBPS section stays intact
    QCOMPARE(s.okCount, 11);
    QCOMPARE(s.warnCount, 0);
    QCOMPARE(s.critCount, 0);
    QCOMPARE(s.excludedXbpsCount, 2);
    QCOMPARE(s.excludedLogCount, 0);
    QVERIFY(s.exclusionHits.contains(QStringLiteral("xbps-rule")));
    QVERIFY(!s.exclusionHits.contains(QStringLiteral("log-rule")));
    QVERIFY(s.exclusionSamples.contains(QStringLiteral("xbps-rule")));
    QVERIFY(!s.exclusionSamples.contains(QStringLiteral("log-rule")));
    QCOMPARE(s.suppressedFindings.size(), 1);
    QCOMPARE(s.suppressedFindings.first().exclusionId, QStringLiteral("xbps-rule"));
    QCOMPARE(s.exclusionSampleLists.value(QStringLiteral("xbps-rule")), QStringList{QStringLiteral("ERROR: rtkit: ...")});
    QVERIFY(!s.exclusionSampleLists.contains(QStringLiteral("log-rule")));
}

void TestMaintenanceEngine::runGpuModeSmokeAndCancel()
{
    MaintenanceDatabase db;
    MaintenanceOptions opts;
    opts.mode = MaintenanceMode::Gpu;
    opts.noSudo = true;

    QStringList consoleLines;
    QStringList sections;
    MaintenanceCallbacks cb;
    cb.onSection = [&](const QString &s) { sections.append(s); };
    cb.onConsoleLog = [&](MaintenanceLogLevel, const QString &ln) { consoleLines.append(ln); };

    const MaintenanceSummary summary = MaintenanceEngine::run(opts, db, cb);
    QVERIFY(summary.completed);
    QVERIFY(!summary.canceled);
    QVERIFY(!sections.isEmpty());
    QVERIFY(!consoleLines.isEmpty());

    // Pre-canceled flag exits immediately as canceled
    auto cancel = std::make_shared<std::atomic_bool>(true);
    cb.cancelFlag = cancel;
    const MaintenanceSummary canceledSummary = MaintenanceEngine::run(opts, db, cb);
    QVERIFY(canceledSummary.canceled);
    QCOMPARE(canceledSummary.statusKey, QStringLiteral("CANCELLED"));
}

QTEST_MAIN(TestMaintenanceEngine)
#include "tst_maintenanceengine.moc"
