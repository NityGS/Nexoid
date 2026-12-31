#include "apppathresolver.h"
#include "orphanscanner.h"

#include <QDir>
#include <QFile>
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

class TestOrphanScanner : public QObject
{
    Q_OBJECT

private slots:
    void detectsRealOrphansWithoutFalsePositivesOnInstalledOrSystemFiles()
    {
        QTemporaryDir home;
        QVERIFY(home.isValid());

        // 1. Installed Flatpak (must NOT be flagged)
        touchFile(home.path() + QStringLiteral("/.var/app/com.google.Chrome/config/google-chrome/Local State"), "{}");

        // 2. Uninstalled real Flatpak leftover (MUST be flagged, not a browser stub)
        touchFile(home.path() + QStringLiteral("/.var/app/org.old.RemovedApp/config/app.conf"), "a=1");

        // 3. Uninstalled browser stub from plasma-browser-integration (MUST be flagged as browser stub)
        touchFile(home.path() + QStringLiteral("/.var/app/org.mozilla.firefox/config/mozilla/native-messaging-hosts/org.kde.plasma.browser_integration.json"), "{}");
        touchFile(home.path() + QStringLiteral("/.local/share/flatpak/overrides/org.mozilla.firefox"),
                  "[Context]\nfilesystems=xdg-config/mozilla/native-messaging-hosts;\n");
        touchFile(home.path() + QStringLiteral("/.local/share/flatpak/overrides/global"), "[Context]\n");

        // 4. Real XDG leftovers from uninstalled / renamed apps (MUST be flagged)
        touchFile(home.path() + QStringLiteral("/.config/neofy/config.json"), "{\"theme\":\"dark\"}");
        touchFile(home.path() + QStringLiteral("/.cache/neofy/art.jpg"), "img");
        touchFile(home.path() + QStringLiteral("/.config/void-maint-guirc"), "[MainWindow]\nMode=check\n");
        touchFile(home.path() + QStringLiteral("/.local/state/Brokkr Flashstaterc"), "[MainWindow]\n");

        // 5. Installed CLI tool via XBPS/PATH and KDE system files (must NOT be flagged!)
        touchFile(home.path() + QStringLiteral("/.config/fastfetch/config.jsonc"), "{}");
        touchFile(home.path() + QStringLiteral("/.config/plasmashellrc"), "[PlasmaViews]\n");
        touchFile(home.path() + QStringLiteral("/.config/kwinrc"), "[Windows]\n");
        touchFile(home.path() + QStringLiteral("/.cache/mesa_shader_cache/index"), "m");
        touchFile(home.path() + QStringLiteral("/.local/state/wireplumber/default-routes"), "r");
        touchFile(home.path() + QStringLiteral("/.config/regmaintrc"), "[MainWindow]\n");

        DesktopAppInfo regmaint;
        regmaint.desktopId = QStringLiteral("regmaint");
        regmaint.binaryName = QStringLiteral("regmaint");
        regmaint.name = QStringLiteral("RegMaint");
        regmaint.origin = AppOrigin::Local;

        DesktopAppInfo chrome;
        chrome.desktopId = QStringLiteral("com.google.Chrome");
        chrome.flatpakId = QStringLiteral("com.google.Chrome");
        chrome.name = QStringLiteral("Google Chrome");
        chrome.origin = AppOrigin::Flatpak;

        QVector<DesktopAppInfo> apps = {regmaint, chrome};
        AppPathResolver resolver(home.path());
        resolver.resolveAll(apps);

        OrphanScanner::EnvironmentSnapshot env;
        env.populated = true;
        env.installedFlatpakIds = {QStringLiteral("com.google.Chrome")};
        env.installedXbpsPackages = {QStringLiteral("fastfetch"), QStringLiteral("fish-shell")};
        env.installedExecutables = {QStringLiteral("fastfetch"), QStringLiteral("fish")};

        OrphanScanner scanner(home.path());
        const QVector<OrphanItem> orphans = scanner.scan(apps, resolver, &env);

        auto hasPathEnding = [&](const QString &suffix) {
            for (const OrphanItem &o : orphans) {
                if (o.path.endsWith(suffix)) {
                    return true;
                }
            }
            return false;
        };

        // Expected orphans detected
        QVERIFY(hasPathEnding(QStringLiteral("/.var/app/org.old.RemovedApp")));
        QVERIFY(hasPathEnding(QStringLiteral("/.var/app/org.mozilla.firefox")));
        QVERIFY(hasPathEnding(QStringLiteral("/.local/share/flatpak/overrides/org.mozilla.firefox")));
        QVERIFY(hasPathEnding(QStringLiteral("/.config/neofy")));
        QVERIFY(hasPathEnding(QStringLiteral("/.cache/neofy")));
        QVERIFY(hasPathEnding(QStringLiteral("/.config/void-maint-guirc")));
        QVERIFY(hasPathEnding(QStringLiteral("/.local/state/Brokkr Flashstaterc")));

        // Browser stub must be tagged as stub; real removed Flatpak must NOT be tagged as stub
        for (const OrphanItem &o : orphans) {
            if (o.path.endsWith(QStringLiteral("/.var/app/org.mozilla.firefox"))) {
                QVERIFY(o.isBrowserIntegrationStub);
            } else if (o.path.endsWith(QStringLiteral("/.var/app/org.old.RemovedApp"))) {
                QVERIFY(!o.isBrowserIntegrationStub);
            }
        }

        // Must NOT flag installed apps, XBPS tools, global override, or Plasma system files
        QVERIFY(!hasPathEnding(QStringLiteral("/.var/app/com.google.Chrome")));
        QVERIFY(!hasPathEnding(QStringLiteral("/overrides/global")));
        QVERIFY(!hasPathEnding(QStringLiteral("/.config/fastfetch")));
        QVERIFY(!hasPathEnding(QStringLiteral("/.config/plasmashellrc")));
        QVERIFY(!hasPathEnding(QStringLiteral("/.config/kwinrc")));
        QVERIFY(!hasPathEnding(QStringLiteral("/.cache/mesa_shader_cache")));
        QVERIFY(!hasPathEnding(QStringLiteral("/.local/state/wireplumber")));
        QVERIFY(!hasPathEnding(QStringLiteral("/.config/regmaintrc")));
    }

    void detectsBrokenLaunchersSymlinksKxmlguiAndAvoidsVoidKdeFalsePositives()
    {
        QTemporaryDir home;
        QVERIFY(home.isValid());

        // Real executable on disk for a valid Wayland wrapper test
        const QString validBin = home.path() + QStringLiteral("/.local/bin/valid-tool");
        touchFile(validBin, "#!/bin/sh\n");
        QFile::setPermissions(validBin, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);

        // 1. Valid user desktop wrappers & Hidden=true autostart mask (must NOT be flagged)
        touchFile(home.path() + QStringLiteral("/.local/share/applications/valid-wrapper.desktop"),
                  QByteArray("[Desktop Entry]\nType=Application\nName=ValidTool\nExec=sh -c \"unset XDG_ACTIVATION_TOKEN; ")
                      + validBin.toUtf8() + QByteArray(" </dev/null >/dev/null 2>&1 &\"\n"));
        touchFile(home.path() + QStringLiteral("/.config/autostart/disabled-system.desktop"),
                  "[Desktop Entry]\nType=Application\nName=DisabledApp\nExec=/usr/bin/nonexistent-masked\nHidden=true\n");

        // 2. Broken user launchers & autostart entries (MUST be flagged as isBrokenLauncher)
        touchFile(home.path() + QStringLiteral("/.local/share/applications/dead-appimage.desktop"),
                  "[Desktop Entry]\nType=Application\nName=DeadApp\nTryExec=/nexoidappimg/dead/dead.AppImage\nExec=/nexoidappimg/dead/launch.sh\n");
        touchFile(home.path() + QStringLiteral("/.local/share/applications/dead-wayland.desktop"),
                  "[Desktop Entry]\nType=Application\nName=DeadWayland\nExec=sh -c \"unset XDG_ACTIVATION_TOKEN; /usr/local/bin/removed-kde-tool </dev/null &\"\n");
        touchFile(home.path() + QStringLiteral("/.config/autostart/dead-flatpak.desktop"),
                  "[Desktop Entry]\nType=Application\nName=OldFlatpak\nExec=flatpak run org.removed.FlatpakApp --minimized\n");

        // 3. Orphaned kxmlgui6 app folder vs installed kxmlgui6 app folder
        touchFile(home.path() + QStringLiteral("/.local/share/kxmlgui6/removed-kde-app/ui.rc"), "<gui/>");
        touchFile(home.path() + QStringLiteral("/.local/share/kxmlgui6/kate/kateui.rc"), "<gui/>");

        // 4. Broken symlink in ~/.config (MUST be flagged as isBrokenSymlink)
        QDir().mkpath(home.path() + QStringLiteral("/.config"));
        QVERIFY(QFile::link(home.path() + QStringLiteral("/missing-target-dir"),
                            home.path() + QStringLiteral("/.config/dead-link")));

        // 5. Uninstalled KDE UserFeedback file vs installed/core Plasma UserFeedback
        touchFile(home.path() + QStringLiteral("/.local/state/UserFeedback.org.kde.removedelisa"), "[Settings]\n");
        touchFile(home.path() + QStringLiteral("/.local/state/UserFeedback.org.kde.kate"), "[Settings]\n");
        touchFile(home.path() + QStringLiteral("/.local/state/UserFeedback.org.kde.plasmashell"), "[Settings]\n");

        // 6. Real Void/KDE/Flatpak false-positive traps that MUST NOT be flagged
        touchFile(home.path() + QStringLiteral("/.config/mimeapps.list"), "[Default Applications]\n");
        touchFile(home.path() + QStringLiteral("/.local/share/pki/nssdb/cert9.db"), "x");
        touchFile(home.path() + QStringLiteral("/.config/katerc.bak"), "[General]\n");
        touchFile(home.path() + QStringLiteral("/.config/spotify/prefs"), "x");
        touchFile(home.path() + QStringLiteral("/.config/my-running-daemon/state.json"), "{}");
        // Curated rule orphan: MControlCenter is NOT installed -> ~/.config/dmitry-s93 gets curated hint
        touchFile(home.path() + QStringLiteral("/.config/dmitry-s93/MControlCenter.conf"), "a=1");

        QVector<DesktopAppInfo> apps;
        AppPathResolver resolver(home.path());

        OrphanScanner::EnvironmentSnapshot env;
        env.populated = true;
        env.installedFlatpakIds = {QStringLiteral("com.spotify.Client")};
        env.installedXbpsPackages = {QStringLiteral("kate")};
        env.installedExecutables = {QStringLiteral("kate")};
        env.runningProcessNames = {QStringLiteral("my-running-daemon")};

        OrphanScanner scanner(home.path());
        const QVector<OrphanItem> orphans = scanner.scan(apps, resolver, &env);

        auto findBySuffix = [&](const QString &suffix) -> const OrphanItem * {
            for (const OrphanItem &o : orphans) {
                if (o.path.endsWith(suffix)) {
                    return &o;
                }
            }
            return nullptr;
        };

        // Must be detected
        const OrphanItem *deadAppImg = findBySuffix(QStringLiteral("/.local/share/applications/dead-appimage.desktop"));
        QVERIFY(deadAppImg != nullptr);
        QVERIFY(deadAppImg->isBrokenLauncher);

        const OrphanItem *deadWayland = findBySuffix(QStringLiteral("/.local/share/applications/dead-wayland.desktop"));
        QVERIFY(deadWayland != nullptr);
        QVERIFY(deadWayland->isBrokenLauncher);

        const OrphanItem *deadFp = findBySuffix(QStringLiteral("/.config/autostart/dead-flatpak.desktop"));
        QVERIFY(deadFp != nullptr);
        QVERIFY(deadFp->isBrokenLauncher);
        QVERIFY(deadFp->isFlatpak);

        QVERIFY(findBySuffix(QStringLiteral("/.local/share/kxmlgui6/removed-kde-app")) != nullptr);

        const OrphanItem *deadLink = findBySuffix(QStringLiteral("/.config/dead-link"));
        QVERIFY(deadLink != nullptr);
        QVERIFY(deadLink->isBrokenSymlink);

        QVERIFY(findBySuffix(QStringLiteral("/.local/state/UserFeedback.org.kde.removedelisa")) != nullptr);

        const OrphanItem *curatedOrphan = findBySuffix(QStringLiteral("/.config/dmitry-s93"));
        QVERIFY(curatedOrphan != nullptr);
        QCOMPARE(curatedOrphan->appHint, QStringLiteral("mcontrolcenter"));

        // Must NOT be falsely flagged
        QVERIFY(findBySuffix(QStringLiteral("/.local/share/applications/valid-wrapper.desktop")) == nullptr);
        QVERIFY(findBySuffix(QStringLiteral("/.config/autostart/disabled-system.desktop")) == nullptr);
        QVERIFY(findBySuffix(QStringLiteral("/.local/share/kxmlgui6/kate")) == nullptr);
        QVERIFY(findBySuffix(QStringLiteral("/.local/state/UserFeedback.org.kde.kate")) == nullptr);
        QVERIFY(findBySuffix(QStringLiteral("/.local/state/UserFeedback.org.kde.plasmashell")) == nullptr);
        QVERIFY(findBySuffix(QStringLiteral("/.config/mimeapps.list")) == nullptr);
        QVERIFY(findBySuffix(QStringLiteral("/.local/share/pki")) == nullptr);
        QVERIFY(findBySuffix(QStringLiteral("/.config/katerc.bak")) == nullptr);
        QVERIFY(findBySuffix(QStringLiteral("/.config/spotify")) == nullptr);
        QVERIFY(findBySuffix(QStringLiteral("/.config/my-running-daemon")) == nullptr);
    }
};

QTEST_MAIN(TestOrphanScanner)
#include "tst_orphanscanner.moc"
