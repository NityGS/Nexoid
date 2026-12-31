#include "apppathresolver.h"
#include "uninstallengine.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QTemporaryDir>
#include <QtTest/QtTest>

namespace
{
void touchFile(const QString &path, const QByteArray &data = "x")
{
    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile f(path);
    QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
    f.write(data);
    f.close();
}
} // namespace

class TestUninstallEngine : public QObject
{
    Q_OBJECT

private slots:
    void blocksProtectedAppsAndSystemPackages()
    {
        QString reason;

        DesktopAppInfo self;
        self.desktopId = QStringLiteral("nexoid");
        self.binaryName = QStringLiteral("nexoid");
        self.name = QStringLiteral("Nexoid");
        QVERIFY(UninstallEngine::isProtectedFromUninstall(self, &reason));
        QVERIFY(!reason.isEmpty());

        DesktopAppInfo plasma;
        plasma.desktopId = QStringLiteral("org.kde.plasma.emojier");
        plasma.xbpsPackage = QStringLiteral("plasma-desktop");
        plasma.name = QStringLiteral("Emoji Selector");
        QVERIFY(UninstallEngine::isProtectedFromUninstall(plasma, &reason));

        DesktopAppInfo nvidia;
        nvidia.desktopId = QStringLiteral("nvidia-settings");
        nvidia.xbpsPackage = QStringLiteral("nvidia");
        nvidia.name = QStringLiteral("NVIDIA X Server Settings");
        QVERIFY(UninstallEngine::isProtectedFromUninstall(nvidia, &reason));

        DesktopAppInfo normalXbps;
        normalXbps.desktopId = QStringLiteral("org.kde.gwenview");
        normalXbps.xbpsPackage = QStringLiteral("gwenview");
        normalXbps.name = QStringLiteral("Gwenview");
        normalXbps.origin = AppOrigin::Native;
        QVERIFY(!UninstallEngine::isProtectedFromUninstall(normalXbps, &reason));
    }

    void buildsAccurateXbpsAndFlatpakPlans()
    {
        QTemporaryDir home;
        QVERIFY(home.isValid());
        touchFile(home.path() + QStringLiteral("/.var/app/com.spotify.Client/config/spotify/prefs"), "a=1");
        touchFile(home.path() + QStringLiteral("/.local/share/flatpak/overrides/com.spotify.Client"), "[Context]\n");
        touchFile(home.path() + QStringLiteral("/.local/share/flatpak/overrides/global"), "[Context]\n");

        UninstallEngine engine(home.path());

        DesktopAppInfo xbpsApp;
        xbpsApp.desktopId = QStringLiteral("org.kde.gwenview");
        xbpsApp.name = QStringLiteral("Gwenview");
        xbpsApp.origin = AppOrigin::Native;
        xbpsApp.xbpsPackage = QStringLiteral("gwenview");
        const auto xbpsPlan = engine.buildPlan(xbpsApp, false);
        QVERIFY(xbpsPlan.allowed);
        QVERIFY(xbpsPlan.requiresSudo);
        QCOMPARE(xbpsPlan.commandDisplay, QStringLiteral("sudo xbps-remove -R -y gwenview"));

        DesktopAppInfo sysFp;
        sysFp.desktopId = QStringLiteral("com.spotify.Client");
        sysFp.flatpakId = QStringLiteral("com.spotify.Client");
        sysFp.name = QStringLiteral("Spotify");
        sysFp.origin = AppOrigin::Flatpak;
        sysFp.flatpakIsSystem = true;
        const auto fpPlan = engine.buildPlan(sysFp, false);
        QVERIFY(fpPlan.allowed);
        QVERIFY(!fpPlan.requiresSudo);
        QCOMPARE(fpPlan.commandDisplay, QStringLiteral("flatpak uninstall --system --delete-data -y com.spotify.Client"));
        for (const AppDataPath &p : fpPlan.userDataPaths) {
            QVERIFY(!p.path.endsWith(QStringLiteral("/overrides/global")));
        }

        DesktopAppInfo userFp = sysFp;
        userFp.flatpakIsSystem = false;
        const auto userFpPlan = engine.buildPlan(userFp, false);
        QVERIFY(userFpPlan.allowed);
        QVERIFY(!userFpPlan.requiresSudo);
        QCOMPARE(userFpPlan.commandDisplay, QStringLiteral("flatpak uninstall --user --delete-data -y com.spotify.Client"));
    }

    void validatesRootPathsAndUninstallsLocalUserAppCompletely()
    {
        QTemporaryDir home;
        QVERIFY(home.isValid());
        UninstallEngine engine(home.path());

        QVERIFY(engine.isAllowedLocalRootPath(QStringLiteral("/usr/local/bin/naaflash")));
        QVERIFY(engine.isAllowedLocalRootPath(QStringLiteral("/usr/local/share/applications/regmaint.desktop")));
        QVERIFY(!engine.isAllowedLocalRootPath(QStringLiteral("/etc/passwd")));
        QVERIFY(!engine.isAllowedLocalRootPath(QStringLiteral("/usr/lib/libc.so.6")));
        QVERIFY(!engine.isAllowedLocalRootPath(QStringLiteral("/usr/local/bin/")));

        // Create a complete fake user-local app inside tmp home
        const QString desktop = home.path() + QStringLiteral("/.local/share/applications/mytool.desktop");
        const QString binary = home.path() + QStringLiteral("/.local/bin/mytool");
        const QString icon = home.path() + QStringLiteral("/.local/share/icons/hicolor/128x128/apps/mytool.png");
        const QString cfg = home.path() + QStringLiteral("/.config/mytool/settings.conf");
        const QString cache = home.path() + QStringLiteral("/.cache/mytool/temp.bin");
        touchFile(desktop, "[Desktop Entry]\nName=MyTool\n");
        touchFile(binary, "#!/bin/sh\n");
        touchFile(icon, "png");
        touchFile(cfg, "theme=dark\n");
        touchFile(cache, "12345");

        DesktopAppInfo app;
        app.desktopId = QStringLiteral("mytool");
        app.name = QStringLiteral("MyTool");
        app.binaryName = QStringLiteral("mytool");
        app.iconName = QStringLiteral("mytool");
        app.desktopFilePath = desktop;
        app.resolvedBinaryPath = binary;
        app.origin = AppOrigin::Local;

        AppPathResolver resolver(home.path());
        resolver.resolve(app);
        QCOMPARE(app.paths.size(), 2);

        const auto plan = engine.buildPlan(app, false);
        QVERIFY(plan.allowed);
        QVERIFY(!plan.requiresSudo);
        QCOMPARE(plan.userPathsToRemove.size(), 3);

        const auto res = engine.execute(app, plan, true, false, QString());
        QVERIFY(res.success);
        QVERIFY(!QFileInfo::exists(desktop));
        QVERIFY(!QFileInfo::exists(binary));
        QVERIFY(!QFileInfo::exists(icon));
        QVERIFY(!QFileInfo::exists(cfg));
        QVERIFY(!QFileInfo::exists(cache));
    }
};

QTEST_MAIN(TestUninstallEngine)
#include "tst_uninstallengine.moc"
