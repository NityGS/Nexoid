#include "maintenancedb.h"

#include <QDir>
#include <QFile>
#include <QTemporaryDir>
#include <QtTest>

class TestMaintenanceDb : public QObject
{
    Q_OBJECT

private slots:
    void builtInDefaultsAreUniversalAndValid();
    void addEditToggleRemoveAndPersist();
    void duplicateAndInvalidRegexRejected();
    void resetDefaultsPreservesOrClearsManual();
    void normalizeAndSuggestPatterns();
    void mergedRegexAndAnyScopeAndExcludedItemsPersist();
    void exportAndImportBackupReplaceAndMerge();
    void recordMatchesAndRunsPersist();
};

void TestMaintenanceDb::builtInDefaultsAreUniversalAndValid()
{
    const auto defaults = MaintenanceDatabase::builtInDefaults();
    QCOMPARE(defaults.size(), 9);

    for (const MaintenanceExclusion &e : defaults) {
        QVERIFY(e.builtIn);
        QVERIFY(e.enabled);
        QVERIFY(e.id.startsWith(QStringLiteral("builtin:")));
        QString err;
        QVERIFY2(e.isPatternValid(&err), qPrintable(e.id + QStringLiteral(": ") + err));
        QVERIFY(!e.label.trimmed().isEmpty());
        QVERIFY(!e.labelEs.trimmed().isEmpty());
        // Ensure no laptop/vendor-specific hardcoding leaked into universal defaults
        QVERIFY(!e.pattern.contains(QStringLiteral("INFINITUME1AF"), Qt::CaseInsensitive));
        QVERIFY(!e.pattern.contains(QStringLiteral("msi-ec"), Qt::CaseInsensitive));
        QVERIFY(!e.pattern.contains(QStringLiteral("wlo1"), Qt::CaseInsensitive));
        QVERIFY(!e.pattern.contains(QStringLiteral("r8169"), Qt::CaseInsensitive));
        QVERIFY(!e.pattern.contains(QStringLiteral("thermal-conf"), Qt::CaseInsensitive));
    }
}

void TestMaintenanceDb::addEditToggleRemoveAndPersist()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString dbPath = tmp.filePath(QStringLiteral("maintenance-db.json"));

    MaintenanceDatabase db;
    QVERIFY(db.load(dbPath));
    const int initialBuiltIn = db.builtInCount();
    QCOMPARE(db.manualCount(), 0);

    // Add manual exclusion
    MaintenanceExclusion item;
    item.scope = ExclusionScope::Log;
    item.matchType = ExclusionMatchType::Contains;
    item.pattern = QStringLiteral("custom-motherboard-acpi-quirk");
    item.label = QStringLiteral("My desktop ACPI notice");
    item.reason = QStringLiteral("Verified harmless on this PC");
    item.sampleLine = QStringLiteral("kern.warn: [1.23] custom-motherboard-acpi-quirk");

    QString err;
    const QString id = db.addManualExclusion(item, dbPath, &err);
    QVERIFY2(!id.isEmpty(), qPrintable(err));
    QVERIFY(QFile::exists(dbPath));
    QCOMPARE(db.manualCount(), 1);
    QVERIFY(!db.changeLog().isEmpty());
    QCOMPARE(db.changeLog().first().action, QStringLiteral("added"));

    // Match works
    const MaintenanceExclusion *hit =
        db.findMatchingExclusion(ExclusionScope::Log, QStringLiteral("kernel: custom-motherboard-acpi-quirk happened"));
    QVERIFY(hit != nullptr);
    QCOMPARE(hit->id, id);

    // Disable a built-in rule and ensure it persists across reload
    QVERIFY(db.setExclusionEnabled(QStringLiteral("builtin:ufw-block"), false, dbPath));

    // Edit manual exclusion
    MaintenanceExclusion edited = *db.findById(id);
    edited.pattern = QStringLiteral("updated-acpi-quirk");
    edited.label = QStringLiteral("Updated ACPI notice");
    QVERIFY(db.updateExclusion(edited, dbPath, &err));

    // Reload from disk in fresh instance
    MaintenanceDatabase reloaded;
    QVERIFY(reloaded.load(dbPath));
    QCOMPARE(reloaded.builtInCount(), initialBuiltIn);
    QCOMPARE(reloaded.manualCount(), 1);
    const MaintenanceExclusion *reloadedManual = reloaded.findById(id);
    QVERIFY(reloadedManual != nullptr);
    QCOMPARE(reloadedManual->pattern, QStringLiteral("updated-acpi-quirk"));
    QCOMPARE(reloadedManual->label, QStringLiteral("Updated ACPI notice"));

    const MaintenanceExclusion *reloadedBuiltIn = reloaded.findById(QStringLiteral("builtin:ufw-block"));
    QVERIFY(reloadedBuiltIn != nullptr);
    QVERIFY(!reloadedBuiltIn->enabled);
    QVERIFY(reloaded.findMatchingExclusion(ExclusionScope::Log, QStringLiteral("[UFW BLOCK] SRC=1.2.3.4")) == nullptr);

    // Cannot remove built-in, can remove manual
    QVERIFY(!reloaded.removeManualExclusion(QStringLiteral("builtin:ufw-block"), dbPath));
    QVERIFY(reloaded.removeManualExclusion(id, dbPath));
    QCOMPARE(reloaded.manualCount(), 0);
}

void TestMaintenanceDb::duplicateAndInvalidRegexRejected()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString dbPath = tmp.filePath(QStringLiteral("db.json"));

    MaintenanceDatabase db;
    QVERIFY(db.load(dbPath));

    MaintenanceExclusion badRegex;
    badRegex.scope = ExclusionScope::Log;
    badRegex.matchType = ExclusionMatchType::Regex;
    badRegex.pattern = QStringLiteral("[unclosed-group");
    QString err;
    QVERIFY(db.addManualExclusion(badRegex, dbPath, &err).isEmpty());
    QVERIFY(!err.isEmpty());

    MaintenanceExclusion first;
    first.scope = ExclusionScope::Xbps;
    first.matchType = ExclusionMatchType::Contains;
    first.pattern = QStringLiteral("/etc/sv/rtkit/run");
    const QString id = db.addManualExclusion(first, dbPath, &err);
    QVERIFY(!id.isEmpty());

    // Case-insensitive duplicate rejected
    MaintenanceExclusion dup = first;
    dup.pattern = QStringLiteral("/ETC/SV/RTKIT/RUN");
    QVERIFY(db.addManualExclusion(dup, dbPath, &err).isEmpty());
    QVERIFY(!err.isEmpty());
}

void TestMaintenanceDb::resetDefaultsPreservesOrClearsManual()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString dbPath = tmp.filePath(QStringLiteral("db.json"));

    MaintenanceDatabase db;
    db.load(dbPath);
    db.setExclusionEnabled(QStringLiteral("builtin:ufw-block"), false, dbPath);

    MaintenanceExclusion m;
    m.scope = ExclusionScope::Check;
    m.matchType = ExclusionMatchType::Contains;
    m.pattern = QStringLiteral("custom-check-warning");
    QVERIFY(!db.addManualExclusion(m, dbPath).isEmpty());
    QCOMPARE(db.manualCount(), 1);

    // Reset keeping manual
    QVERIFY(db.resetBuiltInDefaults(false, dbPath));
    QCOMPARE(db.manualCount(), 1);
    QVERIFY(db.findById(QStringLiteral("builtin:ufw-block"))->enabled);

    // Reset clearing manual
    QVERIFY(db.resetBuiltInDefaults(true, dbPath));
    QCOMPARE(db.manualCount(), 0);
}

void TestMaintenanceDb::normalizeAndSuggestPatterns()
{
    const QString rawLog = QStringLiteral("2026-12-28T23:10:00Z daemon.warn: NetworkManager[1234]: [12.345] something happened");
    const QString norm = MaintenanceDatabase::normalizeLogLine(rawLog);
    QVERIFY(norm.contains(QStringLiteral("NetworkManager[<pid>]:")));
    QVERIFY(norm.contains(QStringLiteral("[<ts>]")));

    // Extra internal spacing (like ddca_get_display_refs padding or sudo columns) is collapsed cleanly
    QCOMPARE(
        MaintenanceDatabase::cleanDisplayLine(
            QStringLiteral("[socklog/user]  org_kde_powerdevil: (ddca_get_display_refs        ) Called")),
        QStringLiteral("[socklog/user] org_kde_powerdevil: (ddca_get_display_refs) Called"));
    QCOMPARE(
        MaintenanceDatabase::cleanDisplayLine(
            QStringLiteral("[socklog/errors] sudo:      nity : a password is required")),
        QStringLiteral("[socklog/errors] sudo: nity : a password is required"));

    const QString suggestedLog = MaintenanceDatabase::suggestPatternFromResult(
        ExclusionScope::Log,
        QStringLiteral("• [dmesg] (x4) nvme nvme0: using unchecked data buffer"));
    QCOMPARE(suggestedLog, QStringLiteral("nvme nvme0: using unchecked data buffer"));

    const QString suggestedXbps = MaintenanceDatabase::suggestPatternFromResult(
        ExclusionScope::Xbps,
        QStringLiteral("• ERROR: rtkit: hash mismatch for /etc/sv/rtkit/run"));
    QCOMPARE(suggestedXbps, QStringLiteral("rtkit: hash mismatch for /etc/sv/rtkit/run"));
}

void TestMaintenanceDb::mergedRegexAndAnyScopeAndExcludedItemsPersist()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString dbPath = tmp.filePath(QStringLiteral("merged-db.json"));

    const QStringList rawErrors = {
        QStringLiteral("[socklog/errors] (x191) elogind[<pid>]: elogind is already running as PID 919"),
        QStringLiteral("[socklog/errors] uvcvideo 3-10:1.1: Failed to resubmit video URB (-1)."),
        QStringLiteral("[socklog/daemon] (x2) NetworkManager[<pid>]: <warn> [<ts>] device (p2p-dev-wlo1): error setting IPv4 forwarding to '0'"),
    };
    const QString mergedPat = MaintenanceDatabase::buildMergedRegexPattern(ExclusionScope::Log, rawErrors);
    QVERIFY(mergedPat.startsWith(QStringLiteral("(?:")));
    QVERIFY(mergedPat.endsWith(QLatin1Char(')')));

    const QStringList branches = MaintenanceDatabase::splitRegexBranches(mergedPat);
    QCOMPARE(branches.size(), 3);

    MaintenanceDatabase db;
    QVERIFY(db.load(dbPath));

    MaintenanceExclusion rule;
    rule.scope = ExclusionScope::Any;
    rule.matchType = ExclusionMatchType::Regex;
    rule.pattern = mergedPat;
    rule.label = QStringLiteral("Smart Log Analysis — 3 merged item(s)");
    rule.excludedItems = rawErrors;
    rule.enabled = true;

    QString err;
    const QString id = db.addManualExclusion(rule, dbPath, &err);
    QVERIFY2(!id.isEmpty(), qPrintable(err));

    const MaintenanceExclusion *saved = db.findById(id);
    QVERIFY(saved != nullptr);
    QCOMPARE(saved->excludedItems.size(), 3);
    // Matches across Log, Xbps, and Check when scope == Any
    QVERIFY(saved->matches(QStringLiteral("elogind[<pid>]: elogind is already running as PID 919"), ExclusionScope::Log));
    QVERIFY(saved->matches(QStringLiteral("uvcvideo 3-10:1.1: Failed to resubmit video URB (-1)."), ExclusionScope::Xbps));
    QVERIFY(saved->matches(QStringLiteral("device (p2p-dev-wlo1): error setting IPv4 forwarding to '0'"), ExclusionScope::Check));

    // Reload from JSON and verify excludedItems + Any scope survived intact
    MaintenanceDatabase reloaded;
    QVERIFY(reloaded.load(dbPath));
    const MaintenanceExclusion *r = reloaded.findById(id);
    QVERIFY(r != nullptr);
    QCOMPARE(r->scope, ExclusionScope::Any);
    QCOMPARE(r->excludedItems.size(), 3);
    QCOMPARE(r->sampleLine, rawErrors.first());

    // Record extra runtime matched lines for a built-in rule and verify accumulation
    QHash<QString, int> hits;
    hits.insert(QStringLiteral("builtin:ufw-block"), 2);
    QHash<QString, QString> samples;
    samples.insert(QStringLiteral("builtin:ufw-block"), QStringLiteral("[dmesg] [UFW BLOCK] SRC=1.1.1.1"));
    QHash<QString, QStringList> lists;
    lists.insert(QStringLiteral("builtin:ufw-block"),
                 {QStringLiteral("[dmesg] [UFW BLOCK] SRC=1.1.1.1"),
                  QStringLiteral("[dmesg] [UFW BLOCK] SRC=2.2.2.2")});
    QVERIFY(reloaded.recordMatches(hits, samples, dbPath, lists));

    MaintenanceDatabase reloaded2;
    QVERIFY(reloaded2.load(dbPath));
    const MaintenanceExclusion *ufw = reloaded2.findById(QStringLiteral("builtin:ufw-block"));
    QVERIFY(ufw != nullptr);
    QCOMPARE(ufw->excludedItems.size(), 2);
}

void TestMaintenanceDb::exportAndImportBackupReplaceAndMerge()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString liveDbPath = tmp.filePath(QStringLiteral("live-db.json"));
    const QString backupPath = tmp.filePath(QStringLiteral("exclusions-backup.json"));
    const QString badJsonPath = tmp.filePath(QStringLiteral("bad.json"));

    // Invalid backup rejected cleanly
    {
        QFile bad(badJsonPath);
        QVERIFY(bad.open(QIODevice::WriteOnly));
        bad.write("{\"notExclusions\": true}");
        bad.close();
        const MaintenanceBackupInfo badInfo = MaintenanceDatabase::inspectBackup(badJsonPath);
        QVERIFY(!badInfo.valid);
    }

    // Build source database with 2 manual rules and 1 disabled built-in, then export backup
    MaintenanceDatabase src;
    QVERIFY(src.load(liveDbPath));
    QVERIFY(src.setExclusionEnabled(QStringLiteral("builtin:ufw-block"), false, liveDbPath));

    MaintenanceExclusion m1;
    m1.scope = ExclusionScope::Xbps;
    m1.matchType = ExclusionMatchType::Contains;
    m1.pattern = QStringLiteral("/etc/sv/rtkit/run");
    m1.label = QStringLiteral("Custom rtkit rule");
    QVERIFY(!src.addManualExclusion(m1, liveDbPath).isEmpty());

    MaintenanceExclusion m2;
    m2.scope = ExclusionScope::Log;
    m2.matchType = ExclusionMatchType::Contains;
    m2.pattern = QStringLiteral("msi-acpi-quirk");
    m2.label = QStringLiteral("Custom MSI ACPI rule");
    QVERIFY(!src.addManualExclusion(m2, liveDbPath).isEmpty());

    QString err;
    QVERIFY2(src.exportBackup(backupPath, &err), qPrintable(err));

    const MaintenanceBackupInfo info = MaintenanceDatabase::inspectBackup(backupPath);
    QVERIFY(info.valid);
    QCOMPARE(info.manualCount, 2);
    QCOMPARE(info.builtInCount, 9);
    QCOMPARE(info.disabledBuiltInCount, 1);

    // Reset live DB completely, then restore via Replace
    QVERIFY(src.resetBuiltInDefaults(true, liveDbPath));
    QCOMPARE(src.manualCount(), 0);
    QVERIFY(src.findById(QStringLiteral("builtin:ufw-block"))->enabled);

    int imported = 0;
    int skipped = 0;
    QVERIFY2(src.importBackup(backupPath, true, liveDbPath, &imported, &skipped, &err), qPrintable(err));
    QCOMPARE(imported, 2);
    QCOMPARE(src.manualCount(), 2);
    QVERIFY(!src.findById(QStringLiteral("builtin:ufw-block"))->enabled);

    // Add a 3rd rule locally, re-enable ufw-block, then Merge the backup (must keep all 3 & skip 2 duplicates)
    QVERIFY(src.setExclusionEnabled(QStringLiteral("builtin:ufw-block"), true, liveDbPath));
    MaintenanceExclusion m3;
    m3.scope = ExclusionScope::Check;
    m3.matchType = ExclusionMatchType::Contains;
    m3.pattern = QStringLiteral("extra-local-rule");
    QVERIFY(!src.addManualExclusion(m3, liveDbPath).isEmpty());

    QVERIFY2(src.importBackup(backupPath, false, liveDbPath, &imported, &skipped, &err), qPrintable(err));
    QCOMPARE(imported, 0);
    QCOMPARE(skipped, 2);
    QCOMPARE(src.manualCount(), 3);
    QVERIFY(src.findById(QStringLiteral("builtin:ufw-block"))->enabled);
}

void TestMaintenanceDb::recordMatchesAndRunsPersist()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());
    const QString dbPath = tmp.filePath(QStringLiteral("db.json"));

    MaintenanceDatabase db;
    db.load(dbPath);

    QHash<QString, int> hits;
    hits.insert(QStringLiteral("builtin:ufw-block"), 5);
    QHash<QString, QString> samples;
    samples.insert(QStringLiteral("builtin:ufw-block"), QStringLiteral("[dmesg] [UFW BLOCK] IN=wlan0"));
    QVERIFY(db.recordMatches(hits, samples, dbPath));

    MaintenanceRunRecord run;
    run.mode = QStringLiteral("check");
    run.status = QStringLiteral("SYSTEM HEALTHY");
    run.okCount = 14;
    run.excludedCount = 5;

    MaintenanceHostProfile prof;
    prof.hostname = QStringLiteral("void-desktop");
    prof.kernel = QStringLiteral("6.12.10_1");
    prof.rootFs = QStringLiteral("ext4");
    prof.gpus = {QStringLiteral("AMD (amdgpu)")};

    QVERIFY(db.recordRun(run, prof, dbPath));

    MaintenanceDatabase reloaded;
    QVERIFY(reloaded.load(dbPath));
    QCOMPARE(reloaded.findById(QStringLiteral("builtin:ufw-block"))->matchCount, 5);
    QCOMPARE(reloaded.findById(QStringLiteral("builtin:ufw-block"))->sampleLine,
             QStringLiteral("[dmesg] [UFW BLOCK] IN=wlan0"));
    QCOMPARE(reloaded.recentRuns().size(), 1);
    QCOMPARE(reloaded.recentRuns().first().okCount, 14);
    QCOMPARE(reloaded.hostProfile().rootFs, QStringLiteral("ext4"));
}

QTEST_MAIN(TestMaintenanceDb)
#include "tst_maintenancedb.moc"
