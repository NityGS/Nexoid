#include "maintenancedb.h"
#include "maintenanceengine.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QTemporaryDir>
#include <QtTest/QTest>

#include <atomic>
#include <memory>
#include <thread>
#include <vector>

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
    void parsePsiMetricsAndThresholds();
    void parseSmartctlAndNvmeJsonReports();
    void validateFstabContentDetectsIssues();
    void parseXbpsAlternativesAndPendingUpdates();
    void parseVulkanAndVaApiSummaries();
    void runParallelCheckModeDeterministicOrder();
    void runGpuModeSmokeAndCancel();
    void selectOldKernelsToPurgeKeepsNewestFallback();
    void collectSafeDesktopAppCachesRespectsRunningAndProtectsSecrets();
    void findSafeBrokenSymlinksOnlyScansSafeFolders();
    void parseTrimCapableMountsSkipsHddAndDeduplicatesBindMounts();
    void collectFirefoxFamilySqliteDbsSkipsRunningAndLocked();
    void hardenEdgeCasesRootfsFstabRoStringAndConcurrentRegex();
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

void TestMaintenanceEngine::parsePsiMetricsAndThresholds()
{
    const QString memPsiTxt = QStringLiteral(
        "some avg10=1.25 avg60=0.50 avg300=0.10 total=224284\n"
        "full avg10=0.40 avg60=0.05 avg300=0.00 total=222877\n");
    const MaintenanceEngine::PsiMetric m = MaintenanceEngine::parsePsiMetrics(memPsiTxt);
    QVERIFY(m.valid);
    QVERIFY(m.hasFull);
    QCOMPARE(m.someAvg10, 1.25);
    QCOMPARE(m.someAvg60, 0.50);
    QCOMPARE(m.someAvg300, 0.10);
    QCOMPARE(m.fullAvg10, 0.40);
    QCOMPARE(m.fullAvg60, 0.05);

    const QString cpuPsiTxt = QStringLiteral("some avg10=2.00 avg60=1.50 avg300=0.75 total=11205864\n");
    const MaintenanceEngine::PsiMetric c = MaintenanceEngine::parsePsiMetrics(cpuPsiTxt);
    QVERIFY(c.valid);
    QVERIFY(!c.hasFull);
    QCOMPARE(c.someAvg60, 1.50);

    QVERIFY(!MaintenanceEngine::parsePsiMetrics(QString()).valid);
}

void TestMaintenanceEngine::parseSmartctlAndNvmeJsonReports()
{
    const QString smartNvmeJson = QStringLiteral(R"({
        "model_name": "SAMSUNG MZVL4512HBLU-00BTW",
        "device": { "protocol": "NVMe" },
        "smart_status": { "passed": true },
        "temperature": { "current": 41 },
        "power_on_time": { "hours": 1520 },
        "nvme_smart_health_information_log": {
            "critical_warning": 0,
            "temperature": 41,
            "available_spare": 100,
            "available_spare_threshold": 10,
            "percentage_used": 6,
            "media_errors": 0,
            "power_on_hours": 1520
        }
    })");
    const MaintenanceEngine::DiskSmartReport r1 =
        MaintenanceEngine::parseSmartctlJson(smartNvmeJson, QStringLiteral("/dev/nvme0n1"));
    QVERIFY(r1.valid);
    QVERIFY(r1.hasSmartStatus);
    QVERIFY(r1.passed);
    QCOMPARE(r1.protocol, QStringLiteral("NVMe"));
    QCOMPARE(r1.model, QStringLiteral("SAMSUNG MZVL4512HBLU-00BTW"));
    QCOMPARE(r1.temperatureC, 41);
    QCOMPARE(r1.percentageUsed, 6);
    QCOMPARE(r1.availableSpare, 100);
    QCOMPARE(r1.availableSpareThreshold, 10);
    QCOMPARE(r1.powerOnHours, 1520);

    const QString smartAtaJson = QStringLiteral(R"({
        "model_name": "Crucial MX500",
        "device": { "protocol": "ATA" },
        "smart_status": { "passed": true },
        "temperature": { "current": 36 },
        "ata_smart_attributes": {
            "table": [
                { "id": 5, "name": "Reallocated_Sector_Ct", "value": 100, "raw": { "value": 2 } },
                { "id": 197, "name": "Current_Pending_Sector", "value": 100, "raw": { "value": 1 } },
                { "id": 198, "name": "Offline_Uncorrectable", "value": 100, "raw": { "value": 0 } },
                { "id": 231, "name": "SSD_Life_Left", "value": 88, "raw": { "value": 0 } }
            ]
        }
    })");
    const MaintenanceEngine::DiskSmartReport r2 =
        MaintenanceEngine::parseSmartctlJson(smartAtaJson, QStringLiteral("/dev/sda"));
    QVERIFY(r2.valid);
    QCOMPARE(r2.reallocatedSectors, 2);
    QCOMPARE(r2.pendingSectors, 1);
    QCOMPARE(r2.uncorrectableSectors, 0);
    QCOMPARE(r2.percentageUsed, 12);

    const QString nvmeCliJson = QStringLiteral(R"({
        "critical_warning": 0,
        "temperature": 313,
        "avail_spare": 98,
        "spare_thresh": 10,
        "percent_used": 9,
        "media_errors": 0,
        "power_on_hours": 840
    })");
    const MaintenanceEngine::DiskSmartReport r3 =
        MaintenanceEngine::parseNvmeSmartLogJson(nvmeCliJson, QStringLiteral("/dev/nvme0n1"));
    QVERIFY(r3.valid);
    QVERIFY(r3.passed);
    QCOMPARE(r3.temperatureC, 40);
    QCOMPARE(r3.percentageUsed, 9);
    QCOMPARE(r3.availableSpare, 98);
    QCOMPARE(r3.powerOnHours, 840);
}

void TestMaintenanceEngine::validateFstabContentDetectsIssues()
{
    const QString fstab = QStringLiteral(
        "# Void Linux fstab\n"
        "UUID=b47c8a97-3b59-4a6e-a655-d3c0514b3a02 / btrfs defaults,noatime 0 0\n"
        "UUID=2B51-3285 /boot/efi vfat defaults,fmask=0077,dmask=0077 0 2\n"
        "tmpfs /tmp tmpfs defaults,nosuid,nodev,size=4G 0 0\n"
        "UUID=deadbeef-0000-0000-0000-000000000000 /mnt/data ext4 defaults 0 2\n"
        "UUID=cafe1234 /mnt/usb ext4 defaults,nofail 0 0\n"
        "UUID=skipme /mnt/manual ext4 defaults,noauto 0 0\n"
        "broken_line_only_two_cols /mnt/bad\n");

    const QSet<QString> uuids = {
        QStringLiteral("b47c8a97-3b59-4a6e-a655-d3c0514b3a02"),
        QStringLiteral("2B51-3285"),
    };
    const MaintenanceEngine::FstabValidationResult res = MaintenanceEngine::validateFstabContent(
        fstab, uuids, {}, {}, {}, [](const QString &) { return false; });

    QCOMPARE(res.verifiedDeviceEntries, 2);
    QCOMPARE(res.issues.size(), 3);
    QCOMPARE(res.issues[0].severity, MaintenanceEngine::FstabCheckIssue::Crit);
    QCOMPARE(res.issues[0].mountPoint, QStringLiteral("/mnt/data"));
    QCOMPARE(res.issues[1].severity, MaintenanceEngine::FstabCheckIssue::Info);
    QCOMPARE(res.issues[1].mountPoint, QStringLiteral("/mnt/usb"));
    QCOMPARE(res.issues[2].severity, MaintenanceEngine::FstabCheckIssue::Warn);
}

void TestMaintenanceEngine::parseXbpsAlternativesAndPendingUpdates()
{
    const QString altOut = QStringLiteral(
        "awk\n"
        " - gawk (current)\n"
        "  - awk:/usr/bin/gawk\n"
        "  - awk.1:/usr/share/man/man1/gawk.1\n"
        "initramfs\n"
        " - dracut (current)\n"
        "  - /etc/kernel.d/post-install/20-initramfs:/usr/libexec/dracut/kernel-hook-postinst\n"
        "sh\n"
        " - dash (current)\n"
        "  - sh:/usr/bin/dash\n"
        " - bash\n"
        "  - sh:/usr/bin/bash\n");
    const QVector<MaintenanceEngine::XbpsAlternativeGroup> groups =
        MaintenanceEngine::parseXbpsAlternatives(altOut);
    QCOMPARE(groups.size(), 3);
    QCOMPARE(groups[0].groupName, QStringLiteral("awk"));
    QCOMPARE(groups[0].currentProvider, QStringLiteral("gawk"));
    QCOMPARE(groups[0].links.size(), 2);
    QCOMPARE(groups[0].links[0].linkPath, QStringLiteral("/usr/bin/awk"));
    QCOMPARE(groups[0].links[1].linkPath, QStringLiteral("/usr/share/man/man1/awk.1"));
    QCOMPARE(groups[1].links.size(), 1);
    QCOMPARE(groups[1].links[0].linkPath, QStringLiteral("/etc/kernel.d/post-install/20-initramfs"));
    QCOMPARE(groups[2].links.size(), 1); // ignores non-current 'bash' provider

    const QString xbpsDryRun = QStringLiteral(
        "[*] Updating repository `https://repo-default.voidlinux.org/current/x86_64-repodata' ...\n"
        "firefox-136.0_1 update x86_64 https://repo-default.voidlinux.org/current 268435456 89128960\n"
        "mesa-26.2.9_1 update x86_64 https://repo-default.voidlinux.org/current 64000000 18500000\n");
    const QVector<MaintenanceEngine::XbpsPendingUpdate> xbpsUpdates =
        MaintenanceEngine::parseXbpsPendingUpdates(xbpsDryRun);
    QCOMPARE(xbpsUpdates.size(), 2);
    QCOMPARE(xbpsUpdates[0].pkgver, QStringLiteral("firefox-136.0_1"));
    QCOMPARE(xbpsUpdates[0].action, QStringLiteral("update"));
    QCOMPARE(xbpsUpdates[0].downloadBytes, 89128960);

    const QString fpOut = QStringLiteral(
        "Application\tBranch\n"
        "org.mozilla.firefox\tstable\n"
        "org.freedesktop.Platform\t24.08\n");
    const QStringList fpUpdates = MaintenanceEngine::parseFlatpakPendingUpdates(fpOut);
    QCOMPARE(fpUpdates,
             (QStringList{QStringLiteral("org.mozilla.firefox (stable)"),
                          QStringLiteral("org.freedesktop.Platform (24.08)")}));
}

void TestMaintenanceEngine::parseVulkanAndVaApiSummaries()
{
    const QString vkOut = QStringLiteral(
        "Vulkan Instance Version: 1.4.370\n"
        "Devices:\n"
        "========\n"
        "GPU0:\n"
        "\tdeviceType = PHYSICAL_DEVICE_TYPE_DISCRETE_GPU\n"
        "\tdeviceName = NVIDIA GeForce RTX 3050 Laptop GPU\n"
        "\tdriverInfo = 620.85.02\n"
        "GPU1:\n"
        "\tdeviceType = PHYSICAL_DEVICE_TYPE_CPU\n"
        "\tdeviceName = llvmpipe (LLVM 20.1.0, 256 bits)\n"
        "\tdriverInfo = Mesa 26.2.8\n");
    const MaintenanceEngine::VulkanSummaryInfo vk = MaintenanceEngine::parseVulkanInfoSummary(vkOut);
    QVERIFY(vk.valid);
    QCOMPARE(vk.instanceVersion, QStringLiteral("1.4.370"));
    QCOMPARE(vk.devices.size(), 2);
    QCOMPARE(vk.devices[0].name, QStringLiteral("NVIDIA GeForce RTX 3050 Laptop GPU"));
    QVERIFY(!vk.devices[0].isSoftware);
    QVERIFY(vk.devices[1].isSoftware);

    const QString vaOut = QStringLiteral(
        "vainfo: VA-API version: 1.22 (libva 2.22.0)\n"
        "vainfo: Driver version: Intel iHD driver for Intel(R) Gen Graphics - 25.1.0\n"
        "vainfo: Supported profile and entrypoints\n"
        "      VAProfileH264High               :\tVAEntrypointVLD\n"
        "      VAProfileHEVCMain10             :\tVAEntrypointVLD\n"
        "      VAProfileVP9Profile0            :\tVAEntrypointVLD\n"
        "      VAProfileAV1Profile0            :\tVAEntrypointVLD\n"
        "      VAProfileH264High               :\tVAEntrypointEncSlice\n");
    const MaintenanceEngine::VaApiSummaryInfo va = MaintenanceEngine::parseVaInfoOutput(vaOut);
    QVERIFY(va.valid);
    QCOMPARE(va.decodeProfileCount, 4);
    QVERIFY(va.hasH264);
    QVERIFY(va.hasHevc);
    QVERIFY(va.hasVp9);
    QVERIFY(va.hasAv1);
    QVERIFY(va.driverVersion.contains(QStringLiteral("Intel iHD")));
}

void TestMaintenanceEngine::runParallelCheckModeDeterministicOrder()
{
    MaintenanceDatabase db;
    MaintenanceOptions opts;
    opts.mode = MaintenanceMode::Check;
    opts.noSudo = true;

    QStringList sections;
    MaintenanceCallbacks cb;
    cb.onSection = [&](const QString &s) { sections.append(s); };

    const MaintenanceSummary summary = MaintenanceEngine::run(opts, db, cb);
    QVERIFY(summary.completed);
    QVERIFY(!summary.canceled);
    QCOMPARE(sections.size(), 8);
    // Verify canonical deterministic section ordering despite parallel worker execution
    QVERIFY(sections[0].contains(QStringLiteral("Kernel")));
    QVERIFY(sections[1].contains(QStringLiteral("runit")));
    QVERIFY(sections[2].contains(QStringLiteral("GPU")));
    QVERIFY(sections[3].contains(QStringLiteral("Storage")));
    QVERIFY(sections[4].contains(QStringLiteral("Plasma")));
    QVERIFY(sections[5].contains(QStringLiteral("XBPS")));
    QVERIFY(sections[6].contains(QStringLiteral("Flatpak")));
    QVERIFY(sections[7].contains(QStringLiteral("Log")));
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

void TestMaintenanceEngine::selectOldKernelsToPurgeKeepsNewestFallback()
{
    QVERIFY(MaintenanceEngine::selectOldKernelsToPurge({}, true).isEmpty());

    // Single fallback kernel is preserved in standard Clean, purged in Deep clean
    const QStringList one = {QStringLiteral("6.12.22_1")};
    QVERIFY(MaintenanceEngine::selectOldKernelsToPurge(one, true).isEmpty());
    QCOMPARE(MaintenanceEngine::selectOldKernelsToPurge(one, false), one);

    // Numeric ordering: 6.12.9_1 < 6.12.22_1 < 6.18.71_1 -> keep 6.18.71_1 in standard Clean
    const QStringList many = {
        QStringLiteral("6.12.22_1"),
        QStringLiteral("6.18.71_1"),
        QStringLiteral("6.12.9_1"),
    };
    const QStringList stdPurge = MaintenanceEngine::selectOldKernelsToPurge(many, true);
    QCOMPARE(stdPurge, (QStringList{QStringLiteral("6.12.9_1"), QStringLiteral("6.12.22_1")}));

    const QStringList deepPurge = MaintenanceEngine::selectOldKernelsToPurge(many, false);
    QCOMPARE(deepPurge,
             (QStringList{QStringLiteral("6.12.9_1"), QStringLiteral("6.12.22_1"), QStringLiteral("6.18.71_1")}));
}

void TestMaintenanceEngine::collectSafeDesktopAppCachesRespectsRunningAndProtectsSecrets()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString home = tmp.path();

    auto writeBlob = [](const QString &path, int bytes) {
        QDir().mkpath(QFileInfo(path).absolutePath());
        QFile f(path);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write(QByteArray(bytes, 'a'));
    };

    // Closed Firefox: cache2 (2 MiB) + sensitive places.sqlite (must NEVER be returned)
    writeBlob(home + QStringLiteral("/.cache/mozilla/firefox/abc.default/cache2/data.bin"), 2 * 1024 * 1024);
    writeBlob(home + QStringLiteral("/.mozilla/firefox/abc.default/places.sqlite"), 2 * 1024 * 1024);

    // Running Discord: Cache (2 MiB) + sensitive Local Storage (must be skipped because running)
    writeBlob(home + QStringLiteral("/.config/discord/Cache/cache_blob"), 2 * 1024 * 1024);
    writeBlob(home + QStringLiteral("/.config/discord/Local Storage/leveldb/0001.ldb"), 2 * 1024 * 1024);

    // Closed VS Code: GPUCache (1.5 MiB) + sensitive User/settings.json (must NEVER be returned)
    writeBlob(home + QStringLiteral("/.config/Code/GPUCache/data_0"), 1536 * 1024);
    writeBlob(home + QStringLiteral("/.config/Code/User/settings.json"), 1024);

    const QSet<QString> runningComms = {QStringLiteral("Discord")};
    const QStringList runningCmdlines = {QStringLiteral("/opt/Discord/Discord --type=renderer")};
    QStringList skipped;

    const auto targets = MaintenanceEngine::collectSafeDesktopAppCaches(home, runningComms, runningCmdlines, &skipped);
    QCOMPARE(skipped, QStringList{QStringLiteral("Discord")});
    QCOMPARE(targets.size(), 2);

    QStringList names;
    for (const auto &t : targets) {
        names.append(t.appName);
        for (const QString &d : t.cacheDirs) {
            QVERIFY(!d.contains(QStringLiteral("Local Storage")));
            QVERIFY(!d.contains(QStringLiteral("Cookies")));
            QVERIFY(!d.contains(QStringLiteral("places.sqlite")));
            QVERIFY(!d.contains(QStringLiteral("/User")));
        }
    }
    QVERIFY(names.contains(QStringLiteral("Firefox")));
    QVERIFY(names.contains(QStringLiteral("VS Code")));
    QVERIFY(!names.contains(QStringLiteral("Discord")));
}

void TestMaintenanceEngine::findSafeBrokenSymlinksOnlyScansSafeFolders()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString home = tmp.path();

    QVERIFY(QDir().mkpath(home + QStringLiteral("/.local/share/applications")));
    QVERIFY(QDir().mkpath(home + QStringLiteral("/.config/autostart")));
    QVERIFY(QDir().mkpath(home + QStringLiteral("/.local/bin")));
    QVERIFY(QDir().mkpath(home + QStringLiteral("/projects")));

    const QString validTarget = home + QStringLiteral("/real_file");
    {
        QFile f(validTarget);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write("ok");
    }

    const QString brokenApp = home + QStringLiteral("/.local/share/applications/dead.desktop");
    const QString validApp = home + QStringLiteral("/.local/share/applications/live.desktop");
    const QString brokenBin = home + QStringLiteral("/.local/bin/deadtool");
    const QString brokenHomeRoot = home + QStringLiteral("/external_disk_link");
    const QString brokenProject = home + QStringLiteral("/projects/unmounted_link");

    QVERIFY(QFile::link(home + QStringLiteral("/nonexistent-1"), brokenApp));
    QVERIFY(QFile::link(validTarget, validApp));
    QVERIFY(QFile::link(home + QStringLiteral("/nonexistent-2"), brokenBin));
    QVERIFY(QFile::link(home + QStringLiteral("/nonexistent-3"), brokenHomeRoot));
    QVERIFY(QFile::link(home + QStringLiteral("/nonexistent-4"), brokenProject));

    const QStringList broken = MaintenanceEngine::findSafeBrokenSymlinks(home);
    QCOMPARE(broken.size(), 2);
    QVERIFY(broken.contains(brokenApp));
    QVERIFY(broken.contains(brokenBin));
    QVERIFY(!broken.contains(validApp));
    QVERIFY(!broken.contains(brokenHomeRoot));
    QVERIFY(!broken.contains(brokenProject));
}

void TestMaintenanceEngine::parseTrimCapableMountsSkipsHddAndDeduplicatesBindMounts()
{
    const QString lsblkJson = QStringLiteral(R"({
        "blockdevices": [
            {
                "name": "nvme0n1",
                "fstype": null,
                "disc-max": 2199023255040,
                "ro": false,
                "children": [
                    {
                        "name": "nvme0n1p1",
                        "mountpoints": ["/boot/efi"],
                        "fstype": "vfat",
                        "disc-max": 2199023255040,
                        "ro": false
                    },
                    {
                        "name": "nvme0n1p2",
                        "mountpoints": ["/var/lib/docker/overlay", "/", "/etc", "/home/nity"],
                        "fstype": "ext4",
                        "disc-max": 2199023255040,
                        "ro": false
                    },
                    {
                        "name": "nvme0n1p3",
                        "mountpoints": ["/home"],
                        "fstype": "btrfs",
                        "disc-max": 2199023255040,
                        "ro": false
                    },
                    {
                        "name": "nvme0n1p4",
                        "mountpoints": ["/mnt/readonly"],
                        "fstype": "ext4",
                        "disc-max": 2199023255040,
                        "ro": true
                    }
                ]
            },
            {
                "name": "sda1",
                "mountpoints": ["/mnt/hdd"],
                "fstype": "ext4",
                "disc-max": 0,
                "ro": false
            }
        ]
    })");

    const QStringList mounts = MaintenanceEngine::parseTrimCapableMounts(lsblkJson);
    QCOMPARE(mounts, (QStringList{QStringLiteral("/"), QStringLiteral("/boot/efi"), QStringLiteral("/home")}));
}

void TestMaintenanceEngine::collectFirefoxFamilySqliteDbsSkipsRunningAndLocked()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString home = tmp.path();

    auto writeFile = [](const QString &path, int bytes) {
        QDir().mkpath(QFileInfo(path).absolutePath());
        QFile f(path);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write(QByteArray(bytes, 'q'));
    };

    // Closed clean LibreWolf profile -> MUST be collected
    const QString cleanDb = home + QStringLiteral("/.librewolf/p1.default/places.sqlite");
    writeFile(cleanDb, 512 * 1024);

    // Profile with active WAL file -> MUST be skipped
    const QString walDb = home + QStringLiteral("/.librewolf/p1.default/favicons.sqlite");
    writeFile(walDb, 512 * 1024);
    writeFile(walDb + QStringLiteral("-wal"), 4096);

    // Locked profile -> MUST be skipped
    const QString lockedDb = home + QStringLiteral("/.librewolf/p2.locked/places.sqlite");
    writeFile(lockedDb, 512 * 1024);
    writeFile(home + QStringLiteral("/.librewolf/p2.locked/lock"), 1);

    // Running Firefox -> MUST be skipped & reported
    const QString ffDb = home + QStringLiteral("/.mozilla/firefox/ff.default/places.sqlite");
    writeFile(ffDb, 512 * 1024);

    QStringList skipped;
    const QStringList dbs = MaintenanceEngine::collectFirefoxFamilySqliteDbs(
        home, {QStringLiteral("firefox")}, {QStringLiteral("/usr/lib/firefox/firefox")}, &skipped);
    QCOMPARE(dbs, QStringList{cleanDb});
    QCOMPARE(skipped, QStringList{QStringLiteral("Firefox")});
}

void TestMaintenanceEngine::hardenEdgeCasesRootfsFstabRoStringAndConcurrentRegex()
{
    // 1. detectRootFsType skips leading rootfs / rootfs pseudo-entry
    const QString initramfsMounts = QStringLiteral(
        "rootfs / rootfs rw 0 0\n"
        "/dev/nvme0n1p2 / btrfs rw,noatime 0 0\n");
    QCOMPARE(MaintenanceEngine::detectRootFsType(initramfsMounts), QStringLiteral("btrfs"));

    // 2. validateFstabContent handles octal \040 spaces in LABEL=
    const QString fstab = QStringLiteral("LABEL=My\\040Data /mnt/data ext4 defaults 0 2\n");
    const auto fstabRes = MaintenanceEngine::validateFstabContent(
        fstab, {}, {}, {QStringLiteral("My\\x20Data")}, {}, [](const QString &) { return true; });
    QCOMPARE(fstabRes.verifiedDeviceEntries, 1);
    QVERIFY(fstabRes.issues.isEmpty());

    // 3. parseTrimCapableMounts handles util-linux string "ro": "1"
    const QString roStringJson = QStringLiteral(R"({
        "blockdevices": [
            {"name": "nvme0n1p1", "mountpoint": "/mnt/ro", "fstype": "ext4", "disc-max": 1000000, "ro": "1"},
            {"name": "nvme0n1p2", "mountpoint": "/", "fstype": "btrfs", "disc-max": 1000000, "ro": "0"}
        ]
    })");
    QCOMPARE(MaintenanceEngine::parseTrimCapableMounts(roStringJson), QStringList{QStringLiteral("/")});

    // 4. Concurrent regex matching after detachAndPrecompile() is race-free
    MaintenanceDatabase db;
    MaintenanceExclusion rx;
    rx.scope = ExclusionScope::Log;
    rx.matchType = ExclusionMatchType::Regex;
    rx.pattern = QStringLiteral("dummy-test-warning-[0-9]+");
    rx.label = QStringLiteral("Concurrent Regex Test");
    QVERIFY(!db.addManualExclusion(rx, QString()).isEmpty());
    db.detachAndPrecompile();

    std::atomic<int> hits{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&db, &hits]() {
            for (int i = 0; i < 200; ++i) {
                if (db.findMatchingExclusion(ExclusionScope::Log, QStringLiteral("dummy-test-warning-42")) != nullptr) {
                    hits.fetch_add(1, std::memory_order_relaxed);
                }
            }
        });
    }
    for (auto &th : threads) {
        th.join();
    }
    QCOMPARE(hits.load(), 800);
}

QTEST_MAIN(TestMaintenanceEngine)
#include "tst_maintenanceengine.moc"
