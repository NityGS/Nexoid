#include "apppathresolver.h"
#include "livestorageanalyzer.h"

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

class TestLiveAnalyzer : public QObject
{
    Q_OBJECT

private slots:
    void autoSplitsUnknownElectronFlatpakSafely()
    {
        QTemporaryDir home;
        QVERIFY(home.isValid());

        const QString base = home.path() + QStringLiteral("/.var/app/dev.example.ChatApp");
        touchFile(base + QStringLiteral("/config/chatapp/settings.json"), "{}");
        touchFile(base + QStringLiteral("/config/chatapp/Cache/blob1"), "123456");
        touchFile(base + QStringLiteral("/config/chatapp/GPUCache/shader1"), "123");
        touchFile(base + QStringLiteral("/config/chatapp/Cookies"), "secret");
        touchFile(base + QStringLiteral("/config/chatapp/Local Storage/leveldb/001.ldb"), "tok");
        touchFile(base + QStringLiteral("/cache/mesa_shader_cache/index"), "m");

        DesktopAppInfo app;
        app.desktopId = QStringLiteral("dev.example.ChatApp");
        app.flatpakId = QStringLiteral("dev.example.ChatApp");
        app.name = QStringLiteral("ChatApp");
        app.origin = AppOrigin::Flatpak;

        AppPathResolver resolver(home.path());
        resolver.resolve(app);

        QVERIFY(app.isSensitive);
        bool sawSettingsConfig = false;
        bool sawInternalCache = false;
        bool sawProfileDataUnchecked = false;

        for (const AppDataPath &p : app.paths) {
            QVERIFY(!p.note.isEmpty());
            if (p.path.endsWith(QStringLiteral("/settings.json"))) {
                QCOMPARE(p.category, EntryCategory::Config);
                QVERIFY(p.defaultSelected);
                sawSettingsConfig = true;
            } else if (p.path.endsWith(QStringLiteral("/Cache"))) {
                QCOMPARE(p.category, EntryCategory::Cache);
                QVERIFY(p.defaultSelected);
                sawInternalCache = true;
            } else if (p.path.endsWith(QStringLiteral("/config/chatapp"))) {
                QCOMPARE(p.category, EntryCategory::Data);
                QVERIFY(!p.defaultSelected);
                sawProfileDataUnchecked = true;
            }
        }
        QVERIFY(sawSettingsConfig);
        QVERIFY(sawInternalCache);
        QVERIFY(sawProfileDataUnchecked);
    }

    void discoversUnknownNativeAppCaseInsensitivelyAndDescribesContents()
    {
        QTemporaryDir home;
        QVERIFY(home.isValid());

        touchFile(home.path() + QStringLiteral("/.config/CoolStudio.conf"), "theme=dark");
        touchFile(home.path() + QStringLiteral("/.cache/CoolStudio/shaders/a.bin"), "123");
        touchFile(home.path() + QStringLiteral("/.local/share/CoolStudio/library.sqlite"), "db");
        touchFile(home.path() + QStringLiteral("/.local/state/CoolStudiostaterc"), "w=800");

        DesktopAppInfo app;
        app.desktopId = QStringLiteral("org.example.coolstudio");
        app.binaryName = QStringLiteral("coolstudio");
        app.name = QStringLiteral("CoolStudio");
        app.origin = AppOrigin::Native;

        AppPathResolver resolver(home.path());
        resolver.resolve(app);

        QCOMPARE(app.paths.size(), 4);
        for (const AppDataPath &p : app.paths) {
            QVERIFY(!p.note.isEmpty());
            if (p.category == EntryCategory::Data) {
                QVERIFY(p.note.contains(QStringLiteral("library.sqlite")));
                QVERIFY(!p.defaultSelected);
            }
        }
    }

    void demotesHeuristicConfigDirContainingAuthData()
    {
        QTemporaryDir home;
        QVERIFY(home.isValid());

        touchFile(home.path() + QStringLiteral("/.config/mybrowser/Default/Cookies"), "cookie");
        touchFile(home.path() + QStringLiteral("/.config/mybrowser/Default/Bookmarks"), "{}");

        DesktopAppInfo app;
        app.desktopId = QStringLiteral("mybrowser");
        app.binaryName = QStringLiteral("mybrowser");
        app.name = QStringLiteral("MyBrowser");
        app.origin = AppOrigin::Native;

        AppPathResolver resolver(home.path());
        resolver.resolve(app);

        QCOMPARE(app.paths.size(), 1);
        QCOMPARE(app.paths.first().category, EntryCategory::Data);
        QVERIFY(!app.paths.first().defaultSelected);
        QVERIFY(app.isSensitive);
    }

    void parsesConfigFileContentsAndRedactsSecrets()
    {
        QTemporaryDir home;
        QVERIFY(home.isValid());

        // 1. INI / KDE rc with a sensitive key
        const QString rcPath = home.path() + QStringLiteral("/.config/sampleapprc");
        touchFile(rcPath,
                  "[MainWindow]\n"
                  "Mode=check\n"
                  "Geometry=abcd\n"
                  "ApiToken=super-secret-value\n"
                  "Password=hunter2\n");
        const QString iniSummary = LiveStorageAnalyzer::inspectConfigFileContent(rcPath, EntryCategory::Config);
        QVERIFY(iniSummary.contains(QStringLiteral("[MainWindow]")));
        QVERIFY(iniSummary.contains(QStringLiteral("Mode")));
        QVERIFY(!iniSummary.contains(QStringLiteral("super-secret-value")));
        QVERIFY(!iniSummary.contains(QStringLiteral("hunter2")));
        QVERIFY(!iniSummary.contains(QStringLiteral("ApiToken")));
        QVERIFY(iniSummary.contains(QStringLiteral("2 sensitive hidden")));

        // 2. JSONC (with comments) and secret redaction
        const QString jsoncPath = home.path() + QStringLiteral("/.config/app/config.jsonc");
        touchFile(jsoncPath,
                  "// User model config\n"
                  "{\n"
                  "  \"enable_gamemode\": true,\n"
                  "  \"use_opengl\": false,\n"
                  "  \"api_key\": \"sk-secret\"\n"
                  "}\n");
        const QString jsonSummary = LiveStorageAnalyzer::inspectConfigFileContent(jsoncPath, EntryCategory::Config);
        QVERIFY(jsonSummary.contains(QStringLiteral("enable_gamemode")));
        QVERIFY(jsonSummary.contains(QStringLiteral("use_opengl")));
        QVERIFY(!jsonSummary.contains(QStringLiteral("api_key")));
        QVERIFY(!jsonSummary.contains(QStringLiteral("sk-secret")));

        // 3. XML settings (Roblox GlobalBasicSettings style)
        const QString xmlPath = home.path() + QStringLiteral("/GlobalBasicSettings_13.xml");
        touchFile(xmlPath,
                  "<roblox version=\"4\"><Item class=\"UserGameSettings\"><Properties>"
                  "<int name=\"FramerateCap\">144</int>"
                  "<float name=\"MasterVolume\">0.8</float>"
                  "</Properties></Item></roblox>");
        const QString xmlSummary = LiveStorageAnalyzer::inspectConfigFileContent(xmlPath, EntryCategory::State);
        QVERIFY(xmlSummary.contains(QStringLiteral("FramerateCap")));
        QVERIFY(xmlSummary.contains(QStringLiteral("MasterVolume")));

        // 4. Flatpak override directives
        const QString ovPath = home.path() + QStringLiteral("/.local/share/flatpak/overrides/org.vinegarhq.Sober");
        touchFile(ovPath, "[Context]\nfilesystems=xdg-run/discord-ipc-0;\n");
        const QString ovSummary = LiveStorageAnalyzer::inspectConfigFileContent(ovPath, EntryCategory::FlatpakOverride);
        QVERIFY(ovSummary.contains(QStringLiteral("filesystems=xdg-run/discord-ipc-0;")));

        // 5. Sensitive filenames & binary files must return empty
        const QString tokPath = home.path() + QStringLiteral("/.config/neofy/tokens.json");
        touchFile(tokPath, "{\"access_token\":\"abc\"}");
        QVERIFY(LiveStorageAnalyzer::inspectConfigFileContent(tokPath, EntryCategory::Config).isEmpty());

        const QString binPath = home.path() + QStringLiteral("/.config/bin.conf");
        touchFile(binPath, QByteArray("\x00\x01\x02\x03\x04", 5));
        QVERIFY(LiveStorageAnalyzer::inspectConfigFileContent(binPath, EntryCategory::Config).isEmpty());
    }
};

QTEST_MAIN(TestLiveAnalyzer)
#include "tst_liveanalyzer.moc"
