#include "appimagemanager.h"
#include "apppathresolver.h"
#include "desktopappscanner.h"
#include "orphanscanner.h"
#include "resetengine.h"
#include "uninstallengine.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QtTest/QtTest>

namespace
{
QByteArray makeMinimalPng()
{
    // Minimal 1x1 transparent PNG
    static const unsigned char kPng[] = {
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D,
        0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00,
        0x0A, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
        0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49,
        0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82
    };
    return QByteArray(reinterpret_cast<const char *>(kPng), sizeof(kPng));
}

QByteArray makeSyntheticAppImageBytes(const QByteArray &payload, bool type2 = true, bool withMagic = true)
{
    QByteArray header(64, '\0');
    header[0] = 0x7f;
    header[1] = 'E';
    header[2] = 'L';
    header[3] = 'F';
    header[4] = 2; // 64-bit
    header[5] = 1; // little-endian
    header[6] = 1; // ELF version
    if (withMagic) {
        header[8] = 'A';
        header[9] = 'I';
        header[10] = type2 ? 0x02 : 0x01;
    } else {
        // Set e_shoff = 64, e_shentsize = 0, e_shnum = 0 so elfEnd = 64
        header[40] = 64;
    }
    QByteArray data = header;
    if (!withMagic) {
        data.append("hsqs");
    }
    data.append(payload);
    return data;
}

bool writeBytes(const QString &path, const QByteArray &data)
{
    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return false;
    }
    return f.write(data) == data.size();
}
} // namespace

class TestAppImageManager : public QObject
{
    Q_OBJECT

private slots:
    void testValidationAndHelpers();
    void testInstallScanResolveResetUpdateUninstall();
    void testUninstallPreservingIsolatedData();
    void testLauncherScriptExecution();
};

void TestAppImageManager::testValidationAndHelpers()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());

    const QString type2File = tmp.filePath(QStringLiteral("Obsidian-1.7.7-x86_64.AppImage"));
    QVERIFY(writeBytes(type2File, makeSyntheticAppImageBytes("payload-v1", true, true)));
    int type = 0;
    QString err;
    QVERIFY(AppImageManager::isValidAppImageFile(type2File, &type, &err));
    QCOMPARE(type, 2);

    const QString type1File = tmp.filePath(QStringLiteral("Legacy.AppImage"));
    QVERIFY(writeBytes(type1File, makeSyntheticAppImageBytes("legacy", false, true)));
    QVERIFY(AppImageManager::isValidAppImageFile(type1File, &type, &err));
    QCOMPARE(type, 1);

    const QString squashOnlyFile = tmp.filePath(QStringLiteral("GoApp-2.0.0.AppImage"));
    QVERIFY(writeBytes(squashOnlyFile, makeSyntheticAppImageBytes("go-runtime", true, false)));
    QVERIFY(AppImageManager::isValidAppImageFile(squashOnlyFile, &type, &err));
    QCOMPARE(type, 2);

    const QString notElfFile = tmp.filePath(QStringLiteral("fake.AppImage"));
    QVERIFY(writeBytes(notElfFile, QByteArray(128, 'A')));
    QVERIFY(!AppImageManager::isValidAppImageFile(notElfFile, &type, &err));
    QVERIFY(!err.isEmpty());

    QCOMPARE(AppImageManager::sanitizeSlug(QStringLiteral("My Cool App 2.0!")), QStringLiteral("my-cool-app-2-0"));
    QCOMPARE(AppImageManager::sanitizeSlug(QStringLiteral("../../../etc")), QStringLiteral("etc"));
    QCOMPARE(AppImageManager::sanitizeSlug(QStringLiteral("config")), QStringLiteral("appimage"));

    QCOMPARE(AppImageManager::inferNameFromFileName(QStringLiteral("Obsidian-1.7.7-x86_64.AppImage")),
             QStringLiteral("Obsidian"));
    QCOMPARE(AppImageManager::inferVersionFromFileName(QStringLiteral("Obsidian-1.7.7-x86_64.AppImage")),
             QStringLiteral("1.7.7"));
    QCOMPARE(AppImageManager::inferNameFromFileName(QStringLiteral("Nexoid-v1.2.3-x86_64.AppImage")),
             QStringLiteral("Nexoid"));
    QCOMPARE(AppImageManager::inferVersionFromFileName(QStringLiteral("Nexoid-v1.2.3-x86_64.AppImage")),
             QStringLiteral("1.2.3"));
    QCOMPARE(AppImageManager::inferVersionFromFileName(QStringLiteral("Krita-5.2.6-beta2-x86_64.AppImage")),
             QStringLiteral("5.2.6-beta2"));

    QCOMPARE(AppImageManager::sanitizeCategories(QStringLiteral("InvalidVendor;Office;TextEditor;")),
             QStringLiteral("Office;Utility;"));
    QCOMPARE(AppImageManager::sanitizeCategories(QStringLiteral("Audio;Video;Player;WebBrowser;")),
             QStringLiteral("AudioVideo;Network;"));
    QCOMPARE(AppImageManager::sanitizeCategories(QStringLiteral("Documentation;")),
             QStringLiteral("Documentation;"));
    QCOMPARE(AppImageManager::sanitizeCategories(QStringLiteral("BogusOnly;")),
             QStringLiteral("Utility;"));

    // Verify local EN/ES language detector and MyMemory JSON response parser.
    QCOMPARE(AppImageManager::detectDescriptionLanguage(
                 QStringLiteral("Cliente nativo de YouTube ligero y rápido")),
             QStringLiteral("es"));
    QCOMPARE(AppImageManager::detectDescriptionLanguage(
                 QStringLiteral("Lightweight and fast native YouTube client")),
             QStringLiteral("en"));

    const QByteArray sampleMyMemory = QByteArrayLiteral(
        "{\"responseData\":{\"translatedText\":\"Lightweight &amp; fast native YouTube client\",\"match\":0.85},"
        "\"quotaFinished\":false,\"responseStatus\":200}");
    const auto parsedTrans = AppImageManager::parseTranslateApiResponse(sampleMyMemory);
    QVERIFY(parsedTrans.ok);
    QCOMPARE(parsedTrans.text, QStringLiteral("Lightweight & fast native YouTube client"));

    const QByteArray sampleQuotaErr = QByteArrayLiteral(
        "{\"responseData\":{\"translatedText\":\"MYMEMORY WARNING: QUOTA EXCEEDED\"},"
        "\"quotaFinished\":true,\"responseStatus\":200}");
    QVERIFY(!AppImageManager::parseTranslateApiResponse(sampleQuotaErr).ok);
}

void TestAppImageManager::testInstallScanResolveResetUpdateUninstall()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());

    const QString fakeHome = tmp.filePath(QStringLiteral("home"));
    const QString fakeRoot = tmp.filePath(QStringLiteral("nexoidappimg"));
    const QString dlDir = tmp.filePath(QStringLiteral("downloads"));
    QDir().mkpath(fakeHome);
    QDir().mkpath(dlDir);

    const QString v1Src = dlDir + QStringLiteral("/SampleNotes-1.0.0-x86_64.AppImage");
    const QString v2Src = dlDir + QStringLiteral("/SampleNotes-2.0.0-x86_64.AppImage");
    QVERIFY(writeBytes(v1Src, makeSyntheticAppImageBytes("sample-notes-v1-binary-payload")));
    QVERIFY(writeBytes(v2Src, makeSyntheticAppImageBytes("sample-notes-v2-newer-binary-payload")));

    AppImageManager mgr(fakeRoot, fakeHome);

    AppImageInstallRequest ireq;
    ireq.sourceAppImagePath = v1Src;
    ireq.name = QStringLiteral("Sample Notes");
    ireq.slug = QStringLiteral("sample-notes");
    ireq.version = QStringLiteral("1.0.0");
    ireq.comment = QStringLiteral("Markdown notes editor");
    ireq.commentEs = QStringLiteral("Editor de notas en Markdown");
    ireq.categories = QStringLiteral("Office;Utility;");
    ireq.isolateData = true;
    ireq.extractedIconBytes = makeMinimalPng();
    ireq.extractedIconExt = QStringLiteral("png");

    const AppImageOperationResult ires = mgr.install(ireq);
    QVERIFY2(ires.success, qPrintable(ires.error));
    QCOMPARE(ires.record.slug, QStringLiteral("sample-notes"));
    QVERIFY(QFileInfo(ires.record.appImagePath).isExecutable());
    QVERIFY(QFileInfo(ires.record.launcherScriptPath).isExecutable());
    QVERIFY(QFileInfo::exists(ires.record.desktopFilePath));
    QVERIFY(QFileInfo::exists(ires.record.iconPath));
    QVERIFY(QDir(ires.record.rootDir + QStringLiteral("/config")).exists());
    QVERIFY(QDir(ires.record.rootDir + QStringLiteral("/data")).exists());
    QVERIFY(QDir(ires.record.rootDir + QStringLiteral("/cache")).exists());
    QVERIFY(QDir(ires.record.rootDir + QStringLiteral("/state")).exists());

    // Validate generated .desktop entry with desktop-file-validate when available.
    const QString dfv = QStandardPaths::findExecutable(QStringLiteral("desktop-file-validate"));
    if (!dfv.isEmpty()) {
        QProcess proc;
        proc.start(dfv, {ires.record.desktopFilePath});
        QVERIFY(proc.waitForFinished(5000));
        QVERIFY2(proc.exitCode() == 0, qPrintable(QString::fromUtf8(proc.readAllStandardOutput() + proc.readAllStandardError())));
    }

    // Duplicate slug install must be rejected cleanly.
    const AppImageOperationResult dupRes = mgr.install(ireq);
    QVERIFY(!dupRes.success);

    // Scan desktop entry via DesktopAppScanner and verify AppOrigin::AppImage.
    const QVector<DesktopAppScanner::SearchDir> dirs = {
        {fakeHome + QStringLiteral("/.local/share/applications"), AppOrigin::Local},
    };
    QVector<DesktopAppInfo> scanned = DesktopAppScanner::scan(dirs, false, false);
    QCOMPARE(scanned.size(), 1);
    QCOMPARE(scanned.first().origin, AppOrigin::AppImage);
    QCOMPARE(scanned.first().appImageSlug, QStringLiteral("sample-notes"));
    QCOMPARE(scanned.first().appImageRootDir, ires.record.rootDir);
    QCOMPARE(scanned.first().appImageVersion, QStringLiteral("1.0.0"));
    QCOMPARE(localizedDesktopComment(scanned.first(), QStringLiteral("en_US")),
             QStringLiteral("Markdown notes editor"));
    QCOMPARE(localizedDesktopComment(scanned.first(), QStringLiteral("es_ES")),
             QStringLiteral("Editor de notas en Markdown"));
    QCOMPARE(AppImageManager::localizedComment(ires.record, QStringLiteral("en_US")),
             QStringLiteral("Markdown notes editor"));
    QCOMPARE(AppImageManager::localizedComment(ires.record, QStringLiteral("es_ES")),
             QStringLiteral("Editor de notas en Markdown"));

    // Verify bilingual comment backfill updates both metadata and .desktop file.
    QVERIFY(mgr.updateBilingualComments(QStringLiteral("sample-notes"),
                                        QStringLiteral("Fast notes editor"),
                                        QStringLiteral("Editor rápido de notas")));
    const auto reloaded = mgr.loadInstalled(QStringLiteral("sample-notes"));
    QVERIFY(reloaded.has_value());
    QCOMPARE(AppImageManager::localizedComment(*reloaded, QStringLiteral("en_US")),
             QStringLiteral("Fast notes editor"));
    QCOMPARE(AppImageManager::localizedComment(*reloaded, QStringLiteral("es_ES")),
             QStringLiteral("Editor rápido de notas"));

    // Populate config, cache, state, and data files inside /nexoidappimg/sample-notes/.
    const QString cfgFile = ires.record.rootDir + QStringLiteral("/config/settings.json");
    const QString cacheFile = ires.record.rootDir + QStringLiteral("/cache/shader.bin");
    const QString stateFile = ires.record.rootDir + QStringLiteral("/state/window.rc");
    const QString dataFile = ires.record.rootDir + QStringLiteral("/data/notebook.db");
    QVERIFY(writeBytes(cfgFile, QByteArrayLiteral("{\"theme\":\"dark\"}")));
    QVERIFY(writeBytes(cacheFile, QByteArrayLiteral("cachedata")));
    QVERIFY(writeBytes(stateFile, QByteArrayLiteral("[Window]\nWidth=900\n")));
    QVERIFY(writeBytes(dataFile, QByteArrayLiteral("important-user-data")));

    // Resolve paths via AppPathResolver and verify all 4 isolated folders are discovered.
    AppPathResolver resolver(fakeHome, fakeRoot);
    resolver.resolve(scanned[0]);
    QVERIFY(scanned[0].paths.size() >= 4);
    bool foundCfg = false;
    bool foundCache = false;
    bool foundState = false;
    bool foundData = false;
    for (const AppDataPath &p : scanned[0].paths) {
        if (p.path.endsWith(QStringLiteral("/config"))) {
            foundCfg = true;
            QVERIFY(p.defaultSelected);
        } else if (p.path.endsWith(QStringLiteral("/cache"))) {
            foundCache = true;
            QVERIFY(p.defaultSelected);
        } else if (p.path.endsWith(QStringLiteral("/state"))) {
            foundState = true;
            QVERIFY(p.defaultSelected);
        } else if (p.path.endsWith(QStringLiteral("/data"))) {
            foundData = true;
            QVERIFY(!p.defaultSelected);
        }
    }
    QVERIFY(foundCfg && foundCache && foundState && foundData);

    // ResetEngine must allow resetting isolated cache/config, while strictly blocking root, appRoot, binary, launch.sh.
    ResetEngine resetEngine(fakeHome, fakeRoot);
    QString why;
    QVERIFY(!resetEngine.validatePathForDeletion(fakeRoot, &why));
    QVERIFY(!resetEngine.validatePathForDeletion(ires.record.rootDir, &why));
    QVERIFY(!resetEngine.validatePathForDeletion(ires.record.appImagePath, &why));
    QVERIFY(!resetEngine.validatePathForDeletion(ires.record.launcherScriptPath, &why));
    QVERIFY(!resetEngine.validatePathForDeletion(ires.record.metadataPath, &why));
    QVERIFY(resetEngine.validatePathForDeletion(ires.record.rootDir + QStringLiteral("/cache"), &why));
    QVERIFY(resetEngine.validatePathForDeletion(ires.record.rootDir + QStringLiteral("/config"), &why));

    // Reset cache with backup enabled and verify backup archive is created while data/config stay intact.
    QVector<AppDataPath> resetBatch;
    for (const AppDataPath &p : scanned[0].paths) {
        if (p.category == EntryCategory::Cache) {
            resetBatch.append(p);
        }
    }
    QCOMPARE(resetBatch.size(), 1);
    ResetEngine::Options rOpts;
    rOpts.moveToTrash = false;
    rOpts.createBackup = true;
    rOpts.backupDirectory = tmp.filePath(QStringLiteral("backups"));
    const ResetReport rRep = resetEngine.execute(scanned[0], resetBatch, rOpts);
    QVERIFY(!rRep.abortedByBackupFailure);
    QVERIFY(rRep.backupCreated);
    QVERIFY(QFileInfo::exists(rRep.backupPath));
    QCOMPARE(rRep.succeededCount, 1);
    QVERIFY(!QFileInfo::exists(cacheFile));
    QVERIFY(QFileInfo::exists(cfgFile));
    QVERIFY(QFileInfo::exists(dataFile));

    // Update AppImage to v2 and verify binary + metadata + desktop entry update while config/data stay untouched!
    const QString oldSha = ires.record.sha256;
    AppImageUpdateRequest ureq;
    ureq.slug = QStringLiteral("sample-notes");
    ureq.newAppImagePath = v2Src;
    ureq.updateDesktopEntry = true;
    ureq.updateIcon = true;
    ureq.overrideName = QStringLiteral("Sample Notes Pro");
    ureq.overrideVersion = QStringLiteral("2.0.0");
    ureq.overrideComment = QStringLiteral("Updated markdown notes editor");
    ureq.overrideCategories = QStringLiteral("Office;Network;");
    ureq.updateIcon = false;
    ureq.hasIsolateDataOverride = true;
    ureq.overrideIsolateData = true;

    const AppImageOperationResult ures = mgr.update(ureq);
    QVERIFY2(ures.success, qPrintable(ures.error));
    QCOMPARE(ures.record.version, QStringLiteral("2.0.0"));
    QCOMPARE(ures.record.name, QStringLiteral("Sample Notes Pro"));
    QCOMPARE(ures.record.categories, QStringLiteral("Office;Network;"));
    QCOMPARE(ures.record.updateIconPref, false);
    QCOMPARE(ures.record.updateDesktopEntryPref, true);
    QVERIFY(ures.record.sha256 != oldSha);
    QVERIFY(QFileInfo::exists(cfgFile));
    QVERIFY(QFileInfo::exists(dataFile));

    // Reload from metadata JSON and confirm preferences & categories survive consecutive updates.
    const auto reloadedAfterUpdate = mgr.loadInstalled(QStringLiteral("sample-notes"));
    QVERIFY(reloadedAfterUpdate.has_value());
    QCOMPARE(reloadedAfterUpdate->categories, QStringLiteral("Office;Network;"));
    QCOMPARE(reloadedAfterUpdate->updateIconPref, false);
    QCOMPARE(reloadedAfterUpdate->updateDesktopEntryPref, true);
    QCOMPARE(reloadedAfterUpdate->isolateData, true);

    // Full uninstall (removeUserTraces = true) must remove folder + desktop entry cleanly without sudo.
    UninstallEngine uninstallEngine(fakeHome, fakeRoot);
    QVERIFY(uninstallEngine.isAllowedAppImageRootPath(ires.record.rootDir));
    QVERIFY(!uninstallEngine.isAllowedAppImageRootPath(fakeRoot));
    QVERIFY(!uninstallEngine.isAllowedAppImageRootPath(ires.record.appImagePath));

    const UninstallEngine::UninstallPlan uplan = uninstallEngine.buildPlan(scanned[0], false, false);
    QVERIFY(uplan.allowed);
    QVERIFY(!uplan.requiresSudo);

    const UninstallEngine::UninstallResult unres =
        uninstallEngine.execute(scanned[0], uplan, true, false, QString(), false);
    QVERIFY2(unres.success, qPrintable(unres.error));
    QVERIFY(!QDir(ires.record.rootDir).exists());
    QVERIFY(!QFileInfo::exists(ires.record.desktopFilePath));
}

void TestAppImageManager::testUninstallPreservingIsolatedData()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());

    const QString fakeHome = tmp.filePath(QStringLiteral("home"));
    const QString fakeRoot = tmp.filePath(QStringLiteral("nexoidappimg"));
    const QString src = tmp.filePath(QStringLiteral("KeepData-1.0.AppImage"));
    QDir().mkpath(fakeHome);
    QVERIFY(writeBytes(src, makeSyntheticAppImageBytes("keep-data-binary")));

    AppImageManager mgr(fakeRoot, fakeHome);
    AppImageInstallRequest req;
    req.sourceAppImagePath = src;
    req.name = QStringLiteral("KeepData");
    req.slug = QStringLiteral("keepdata");
    req.isolateData = true;
    const AppImageOperationResult ires = mgr.install(req);
    QVERIFY(ires.success);

    const QString cfgFile = ires.record.rootDir + QStringLiteral("/config/user.conf");
    QVERIFY(writeBytes(cfgFile, QByteArrayLiteral("key=value\n")));

    DesktopAppInfo app;
    app.desktopId = ires.record.desktopId;
    app.name = ires.record.name;
    app.desktopFilePath = ires.record.desktopFilePath;
    app.origin = AppOrigin::AppImage;
    app.appImageSlug = ires.record.slug;
    app.appImageRootDir = ires.record.rootDir;
    app.appImagePath = ires.record.appImagePath;

    UninstallEngine uninstallEngine(fakeHome, fakeRoot);
    const UninstallEngine::UninstallPlan plan = uninstallEngine.buildPlan(app, false, false);
    QVERIFY(plan.allowed);
    const UninstallEngine::UninstallResult unres =
        uninstallEngine.execute(app, plan, false, false, QString(), false);
    QVERIFY2(unres.success, qPrintable(unres.error));

    // Binary, launcher, metadata, and desktop entry must be removed, while config/ stays preserved!
    QVERIFY(!QFileInfo::exists(ires.record.appImagePath));
    QVERIFY(!QFileInfo::exists(ires.record.launcherScriptPath));
    QVERIFY(!QFileInfo::exists(ires.record.metadataPath));
    QVERIFY(!QFileInfo::exists(ires.record.desktopFilePath));
    QVERIFY(QFileInfo::exists(cfgFile));
}

void TestAppImageManager::testLauncherScriptExecution()
{
    QTemporaryDir tmp;
    QVERIFY(tmp.isValid());

    const QString appRoot = tmp.filePath(QStringLiteral("nexoidappimg/demo"));
    QDir().mkpath(appRoot);

    // Create a mock executable script named demo.AppImage that prints its XDG env vars.
    const QString mockBin = appRoot + QStringLiteral("/demo.AppImage");
    QVERIFY(writeBytes(mockBin,
                       QByteArrayLiteral("#!/bin/sh\n"
                                         "printf 'CFG=%s\\nDATA=%s\\nCACHE=%s\\nSTATE=%s\\n' "
                                         "\"$XDG_CONFIG_HOME\" \"$XDG_DATA_HOME\" \"$XDG_CACHE_HOME\" \"$XDG_STATE_HOME\"\n")));
    QFile::setPermissions(mockBin,
                          QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);

    const QString launcherPath = appRoot + QStringLiteral("/launch.sh");
    const QString script = AppImageManager::generateLauncherScript(appRoot, QStringLiteral("demo.AppImage"), true);
    QVERIFY(writeBytes(launcherPath, script.toUtf8()));
    QFile::setPermissions(launcherPath,
                          QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);

    QProcess proc;
    proc.start(launcherPath, {});
    QVERIFY(proc.waitForFinished(5000));
    QCOMPARE(proc.exitCode(), 0);
    const QString out = QString::fromUtf8(proc.readAllStandardOutput());
    QVERIFY(out.contains(QStringLiteral("CFG=%1/config\n").arg(appRoot)));
    QVERIFY(out.contains(QStringLiteral("DATA=%1/data\n").arg(appRoot)));
    QVERIFY(out.contains(QStringLiteral("CACHE=%1/cache\n").arg(appRoot)));
    QVERIFY(out.contains(QStringLiteral("STATE=%1/state\n").arg(appRoot)));
    QVERIFY(QDir(appRoot + QStringLiteral("/config")).exists());
    QVERIFY(QDir(appRoot + QStringLiteral("/data")).exists());
    QVERIFY(QDir(appRoot + QStringLiteral("/cache")).exists());
    QVERIFY(QDir(appRoot + QStringLiteral("/state")).exists());
}

QTEST_GUILESS_MAIN(TestAppImageManager)
#include "tst_appimagemanager.moc"
