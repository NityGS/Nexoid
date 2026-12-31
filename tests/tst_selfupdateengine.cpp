#include "selfupdateengine.h"

#include <QtTest>

class TestSelfUpdateEngine : public QObject
{
    Q_OBJECT

private slots:
    void testNormalizeAndCompareVersions()
    {
        QCOMPARE(SelfUpdateEngine::normalizeVersion(QStringLiteral("v1.0.2")), QStringLiteral("1.0.2"));
        QCOMPARE(SelfUpdateEngine::normalizeVersion(QStringLiteral("  V2.10.0  ")), QStringLiteral("2.10.0"));

        QCOMPARE(SelfUpdateEngine::compareVersions(QStringLiteral("1.0"), QStringLiteral("1.0.0")), 0);
        QVERIFY(SelfUpdateEngine::compareVersions(QStringLiteral("1.0.3"), QStringLiteral("1.0.2")) > 0);
        QVERIFY(SelfUpdateEngine::compareVersions(QStringLiteral("1.0.10"), QStringLiteral("1.0.2")) > 0);
        QVERIFY(SelfUpdateEngine::compareVersions(QStringLiteral("1.1.0"), QStringLiteral("1.0.99")) > 0);
        QVERIFY(SelfUpdateEngine::compareVersions(QStringLiteral("1.0.2"), QStringLiteral("1.0.2-rc1")) > 0);
        QVERIFY(SelfUpdateEngine::compareVersions(QStringLiteral("1.0.1"), QStringLiteral("1.0.2")) < 0);
    }

    void testParseSha256Text()
    {
        const QString valid = QStringLiteral(
            "497790578ee58217f873c29521e821dbd9b49667f6b0f96d0f99ff4c4f3e18b4  Nexoid-v1.0.1-x86_64.AppImage\n");
        QCOMPARE(SelfUpdateEngine::parseSha256Text(valid),
                 QStringLiteral("497790578ee58217f873c29521e821dbd9b49667f6b0f96d0f99ff4c4f3e18b4"));

        QVERIFY(SelfUpdateEngine::parseSha256Text(QStringLiteral("not-a-valid-hash  file.AppImage")).isEmpty());
        QVERIFY(SelfUpdateEngine::parseSha256Text(QStringLiteral("123456")).isEmpty());
    }

    void testParseGitHubReleaseJson()
    {
        const QByteArray sample = QByteArrayLiteral(
            "{"
            "\"tag_name\": \"v1.1.0\","
            "\"name\": \"Nexoid v1.1.0\","
            "\"body\": \"### Added\\n- Auto updater\","
            "\"html_url\": \"https://github.com/NityGS/Nexoid/releases/tag/v1.1.0\","
            "\"published_at\": \"2026-12-26T20:00:00Z\","
            "\"assets\": ["
            "  {"
            "    \"name\": \"Nexoid-v1.1.0-x86_64.AppImage\","
            "    \"size\": 41943040,"
            "    \"browser_download_url\": \"https://github.com/NityGS/Nexoid/releases/download/v1.1.0/Nexoid-v1.1.0-x86_64.AppImage\""
            "  },"
            "  {"
            "    \"name\": \"Nexoid-v1.1.0-x86_64.AppImage.sha256\","
            "    \"size\": 98,"
            "    \"browser_download_url\": \"https://github.com/NityGS/Nexoid/releases/download/v1.1.0/Nexoid-v1.1.0-x86_64.AppImage.sha256\""
            "  }"
            "]"
            "}");

        const ReleaseUpdateInfo newer = SelfUpdateEngine::parseGitHubReleaseJson(sample, QStringLiteral("1.0.2"));
        QVERIFY(newer.ok);
        QVERIFY(newer.updateAvailable);
        QCOMPARE(newer.latestTag, QStringLiteral("v1.1.0"));
        QCOMPARE(newer.latestVersion, QStringLiteral("1.1.0"));
        QCOMPARE(newer.appImageName, QStringLiteral("Nexoid-v1.1.0-x86_64.AppImage"));
        QCOMPARE(newer.appImageSize, qint64(41943040));
        QVERIFY(newer.sha256Url.endsWith(QStringLiteral(".AppImage.sha256")));

        const ReleaseUpdateInfo same = SelfUpdateEngine::parseGitHubReleaseJson(sample, QStringLiteral("1.1.0"));
        QVERIFY(same.ok);
        QVERIFY(!same.updateAvailable);

        const ReleaseUpdateInfo invalid = SelfUpdateEngine::parseGitHubReleaseJson("{bad json", QStringLiteral("1.0.2"));
        QVERIFY(!invalid.ok);
    }

    void testBilingualChangelogSelection()
    {
        const QString english = QStringLiteral(
            "### Changed\n- English change\n\n### Running the AppImage (`x86_64`, glibc)\n\n```sh\n./Nexoid-v1.1.7-x86_64.AppImage\n```");
        const QString spanishChangelog = QStringLiteral(
            "# Registro de cambios\n\n"
            "## [v1.1.7] - 2026-12-26\n\n"
            "### Cambiado\n- Cambio en español\n\n"
            "## [v1.1.6] - 2026-12-26\n\n"
            "### Corregido\n- Corrección anterior\n");

        QVERIFY(SelfUpdateEngine::extractChangelogSection(spanishChangelog, QStringLiteral("v1.1.7"))
                    .startsWith(QStringLiteral("### Cambiado")));
        QVERIFY(SelfUpdateEngine::extractChangelogSection(spanishChangelog, QStringLiteral("1.1.6")).contains(QStringLiteral("Corrección anterior")));
        QVERIFY(SelfUpdateEngine::extractChangelogSection(spanishChangelog, QStringLiteral("v9.9.9")).isEmpty());

        const QString esNotes = SelfUpdateEngine::localizedReleaseNotes(
            english, spanishChangelog, QStringLiteral("v1.1.7"), QStringLiteral("es_ES"));
        QVERIFY(esNotes.contains(QStringLiteral("Cambio en español")));
        QVERIFY(!esNotes.contains(QStringLiteral("English change")));
        QVERIFY(esNotes.contains(QStringLiteral("### Ejecutar el AppImage")));

        const QString enNotes = SelfUpdateEngine::localizedReleaseNotes(
            english, spanishChangelog, QStringLiteral("v1.1.7"), QStringLiteral("en_US"));
        QCOMPARE(enNotes, english);

        const QString missingSpanish = SelfUpdateEngine::localizedReleaseNotes(
            english, spanishChangelog, QStringLiteral("v9.9.9"), QStringLiteral("es_ES"));
        QCOMPARE(missingSpanish, english);
    }
};

QTEST_MAIN(TestSelfUpdateEngine)
#include "tst_selfupdateengine.moc"
