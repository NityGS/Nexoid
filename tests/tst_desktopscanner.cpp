#include "desktopappscanner.h"

#include <QDir>
#include <QFile>
#include <QTemporaryDir>
#include <QtTest/QtTest>

namespace
{
void writeTextFile(const QString &path, const QString &content)
{
    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile f(path);
    QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text));
    f.write(content.toUtf8());
    f.close();
}
} // namespace

class TestDesktopScanner : public QObject
{
    Q_OBJECT

private slots:
    void unwrapExecHandlesWrappersAndFlatpak()
    {
        const auto r1 = DesktopAppScanner::unwrapExec(
            QStringLiteral("sh -c \"unset XDG_ACTIVATION_TOKEN DESKTOP_STARTUP_ID; /usr/local/bin/regmaint </dev/null >/dev/null 2>&1 &\""));
        QCOMPARE(r1.binaryName, QStringLiteral("regmaint"));
        QVERIFY(!r1.isFlatpak);

        const auto r2 = DesktopAppScanner::unwrapExec(
            QStringLiteral("/usr/bin/flatpak run --branch=stable --arch=x86_64 --command=/app/bin/chrome --file-forwarding com.google.Chrome @@u %U @@"));
        QVERIFY(r2.isFlatpak);
        QCOMPARE(r2.flatpakId, QStringLiteral("com.google.Chrome"));

        const auto r3 = DesktopAppScanner::unwrapExec(
            QStringLiteral("env FOO=1 /usr/bin/dolphin %u"));
        QCOMPARE(r3.binaryName, QStringLiteral("dolphin"));
    }

    void scanRespectsPrecedenceFilteringAndTerminalFlag()
    {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());

        const QString userDir = tmp.path() + QStringLiteral("/user");
        const QString flatpakDir = tmp.path() + QStringLiteral("/flatpak");
        const QString sysDir = tmp.path() + QStringLiteral("/sys");

        // Visible native app
        writeTextFile(sysDir + QStringLiteral("/org.kde.dolphin.desktop"),
                      QStringLiteral("[Desktop Entry]\nType=Application\nName=Dolphin\nExec=dolphin %u\nIcon=system-file-manager\n"));

        // Hidden / NoDisplay KCM module should be skipped
        writeTextFile(sysDir + QStringLiteral("/kcm_mouse.desktop"),
                      QStringLiteral("[Desktop Entry]\nType=Application\nName=Mouse\nExec=kcmshell6 kcm_mouse\nNoDisplay=true\n"));

        // GNOME-only app should be skipped in KDE
        writeTextFile(sysDir + QStringLiteral("/gnome-only.desktop"),
                      QStringLiteral("[Desktop Entry]\nType=Application\nName=GnomeOnly\nExec=gnome-only\nOnlyShowIn=GNOME;\n"));

        // Terminal app should be tagged isTerminal=true
        writeTextFile(sysDir + QStringLiteral("/btop.desktop"),
                      QStringLiteral("[Desktop Entry]\nType=Application\nName=btop++\nExec=btop\nTerminal=true\n"));

        // System entry overridden by user Hidden=true must stay hidden
        writeTextFile(sysDir + QStringLiteral("/hidden-by-user.desktop"),
                      QStringLiteral("[Desktop Entry]\nType=Application\nName=HiddenByUser\nExec=foo\n"));
        writeTextFile(userDir + QStringLiteral("/hidden-by-user.desktop"),
                      QStringLiteral("[Desktop Entry]\nType=Application\nName=HiddenByUser\nExec=foo\nHidden=true\n"));

        // Flatpak app
        writeTextFile(flatpakDir + QStringLiteral("/org.vinegarhq.Sober.desktop"),
                      QStringLiteral("[Desktop Entry]\nType=Application\nName=Sober\nExec=/usr/bin/flatpak run --branch=stable org.vinegarhq.Sober\nX-Flatpak=org.vinegarhq.Sober\n"));

        // Local wrapper app (NaaFlash style)
        writeTextFile(userDir + QStringLiteral("/naaflash.desktop"),
                      QStringLiteral("[Desktop Entry]\nType=Application\nName=NaaFlash\nExec=sh -c \"unset XDG_ACTIVATION_TOKEN; /usr/local/bin/naaflash &\"\n"));

        const QVector<DesktopAppScanner::SearchDir> dirs = {
            {userDir, AppOrigin::Local},
            {flatpakDir, AppOrigin::Flatpak},
            {sysDir, AppOrigin::Native},
        };

        const QVector<DesktopAppInfo> apps = DesktopAppScanner::scan(dirs);
        QCOMPARE(apps.size(), 4);

        auto findById = [&](const QString &id) -> const DesktopAppInfo * {
            for (const auto &a : apps) {
                if (a.desktopId == id) {
                    return &a;
                }
            }
            return nullptr;
        };

        QVERIFY(findById(QStringLiteral("kcm_mouse")) == nullptr);
        QVERIFY(findById(QStringLiteral("gnome-only")) == nullptr);
        QVERIFY(findById(QStringLiteral("hidden-by-user")) == nullptr);

        const auto *btop = findById(QStringLiteral("btop"));
        QVERIFY(btop != nullptr);
        QVERIFY(btop->isTerminal);

        const auto *sober = findById(QStringLiteral("org.vinegarhq.Sober"));
        QVERIFY(sober != nullptr);
        QCOMPARE(sober->origin, AppOrigin::Flatpak);
        QCOMPARE(sober->flatpakId, QStringLiteral("org.vinegarhq.Sober"));

        const auto *naa = findById(QStringLiteral("naaflash"));
        QVERIFY(naa != nullptr);
        QCOMPARE(naa->origin, AppOrigin::Local);
        QCOMPARE(naa->binaryName, QStringLiteral("naaflash"));
    }

    void parseXbpsOwnerOutputHandlesRegularFilesAndSymlinks()
    {
        const QString sample = QStringLiteral(
            "dolphin-26.12.0_1: /usr/share/applications/org.kde.dolphin.desktop (regular file)\n"
            "firefox-162.0.2_1: /usr/share/applications/firefox.desktop -> /usr/lib/firefox/firefox.desktop (link)\n");
        const QHash<QString, QString> owners = DesktopAppScanner::parseXbpsOwnerOutput(sample);
        QCOMPARE(owners.value(QStringLiteral("/usr/share/applications/org.kde.dolphin.desktop")),
                 QStringLiteral("dolphin-26.12.0_1"));
        QCOMPARE(owners.value(QStringLiteral("/usr/share/applications/firefox.desktop")),
                 QStringLiteral("firefox-162.0.2_1"));
    }

    void desktopAllowedInEnvironmentHandlesKdeAndXfce()
    {
        QVERIFY(DesktopAppScanner::desktopAllowedInEnvironment(
            QStringLiteral("XFCE;"), QString(), QStringLiteral("XFCE")));
        QVERIFY(!DesktopAppScanner::desktopAllowedInEnvironment(
            QStringLiteral("XFCE;"), QString(), QStringLiteral("KDE")));
        QVERIFY(!DesktopAppScanner::desktopAllowedInEnvironment(
            QString(), QStringLiteral("XFCE;"), QStringLiteral("XFCE")));
        QVERIFY(DesktopAppScanner::desktopAllowedInEnvironment(
            QString(), QStringLiteral("GNOME;"), QStringLiteral("XFCE")));
        QVERIFY(DesktopAppScanner::desktopAllowedInEnvironment(
            QStringLiteral("KDE;"), QString(), QString()));
    }
};

QTEST_MAIN(TestDesktopScanner)
#include "tst_desktopscanner.moc"
