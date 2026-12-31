#include "apppathresolver.h"

#include <QDir>
#include <QFile>
#include <QTemporaryDir>
#include <QtTest/QtTest>

namespace
{
void touchFile(const QString &path, const QByteArray &data = "hello")
{
    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile f(path);
    QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
    f.write(data);
    f.close();
}
} // namespace

class TestPathResolver : public QObject
{
    Q_OBJECT

private slots:
    void resolvesFlatpakWithoutTouchingGlobalOverride()
    {
        QTemporaryDir home;
        QVERIFY(home.isValid());

        touchFile(home.path() + QStringLiteral("/.var/app/org.vinegarhq.Sober/config/sober/config.json"), "{}");
        touchFile(home.path() + QStringLiteral("/.var/app/org.vinegarhq.Sober/cache/shader.bin"), "123456");
        touchFile(home.path() + QStringLiteral("/.var/app/org.vinegarhq.Sober/data/sober/appData/GlobalBasicSettings_13.xml"), "<x/>");
        touchFile(home.path() + QStringLiteral("/.var/app/org.vinegarhq.Sober/data/sober/cookies"), "tok");
        touchFile(home.path() + QStringLiteral("/.local/share/flatpak/overrides/org.vinegarhq.Sober"), "[Context]\n");
        touchFile(home.path() + QStringLiteral("/.local/share/flatpak/overrides/global"), "[Context]\n");

        DesktopAppInfo app;
        app.desktopId = QStringLiteral("org.vinegarhq.Sober");
        app.name = QStringLiteral("Sober");
        app.origin = AppOrigin::Flatpak;
        app.flatpakId = QStringLiteral("org.vinegarhq.Sober");

        AppPathResolver resolver(home.path());
        resolver.resolve(app);

        QVERIFY(app.isSensitive);
        QVERIFY(app.paths.size() >= 5);
        bool sawConfig = false, sawCache = false, sawState = false, sawData = false, sawOverride = false;
        for (const AppDataPath &p : app.paths) {
            QVERIFY(!p.path.endsWith(QStringLiteral("/overrides/global")));
            QVERIFY(!p.note.isEmpty());
            if (p.category == EntryCategory::Config) {
                sawConfig = true;
                QVERIFY(p.defaultSelected);
            } else if (p.category == EntryCategory::Cache) {
                sawCache = true;
                QVERIFY(p.defaultSelected);
            } else if (p.category == EntryCategory::State) {
                sawState = true;
                QVERIFY(p.defaultSelected);
            } else if (p.category == EntryCategory::Data) {
                sawData = true;
                QVERIFY(!p.defaultSelected);
            } else if (p.category == EntryCategory::FlatpakOverride) {
                sawOverride = true;
                QVERIFY(!p.defaultSelected);
            }
        }
        QVERIFY(sawConfig && sawCache && sawState && sawData && sawOverride);

        // Generic uncurated Flatpak still resolves via fallback
        touchFile(home.path() + QStringLiteral("/.var/app/org.example.Demo/config/a.conf"), "x");
        touchFile(home.path() + QStringLiteral("/.var/app/org.example.Demo/cache/b.bin"), "y");
        DesktopAppInfo genericFp;
        genericFp.desktopId = QStringLiteral("org.example.Demo");
        genericFp.flatpakId = QStringLiteral("org.example.Demo");
        genericFp.origin = AppOrigin::Flatpak;
        resolver.resolve(genericFp);
        QCOMPARE(genericFp.paths.size(), 2);
        QCOMPARE(genericFp.paths.at(0).confidence, MatchConfidence::Exact);
    }

    void resolvesCuratedAndKdePathsAndProtectsCoreFiles()
    {
        QTemporaryDir home;
        QVERIFY(home.isValid());

        touchFile(home.path() + QStringLiteral("/.config/NaaFlash/NaaFlash.conf"), "a=1");
        touchFile(home.path() + QStringLiteral("/.local/state/NaaFlashstaterc"), "b=2");
        touchFile(home.path() + QStringLiteral("/.config/plasmashellrc"), "protected");

        DesktopAppInfo naa;
        naa.desktopId = QStringLiteral("naaflash");
        naa.binaryName = QStringLiteral("naaflash");
        naa.name = QStringLiteral("NaaFlash");
        naa.origin = AppOrigin::Local;

        AppPathResolver resolver(home.path());
        resolver.resolve(naa);

        QCOMPARE(naa.paths.size(), 2);
        QVERIFY(resolver.isProtectedPath(home.path() + QStringLiteral("/.config/plasmashellrc")));
        QVERIFY(resolver.isProtectedPath(home.path() + QStringLiteral("/.config")));
        QVERIFY(resolver.isProtectedPath(QStringLiteral("/etc/passwd")));
    }
};

QTEST_MAIN(TestPathResolver)
#include "tst_pathresolver.moc"
