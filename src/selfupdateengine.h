#pragma once

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QtGlobal>

#include <functional>

enum class UpdateInstallMode {
    AppImage,
    SourceBuild,
    UnknownBinary,
};

struct UpdateEnvironment {
    UpdateInstallMode mode = UpdateInstallMode::UnknownBinary;
    QString currentVersion;
    QString appImagePath;
    QString sourceRepoDir;
    QString buildDir;
    QString installPrefix;
    QString executablePath;
    bool requiresSudo = false;
};

struct ReleaseUpdateInfo {
    bool ok = false;
    bool updateAvailable = false;
    QString error;
    QString currentVersion;
    QString latestTag;
    QString latestVersion;
    QString releaseTitle;
    QString releaseNotes;
    QString spanishChangelog;
    QString htmlUrl;
    QString appImageUrl;
    QString appImageName;
    qint64 appImageSize = 0;
    QString sha256Url;
};

struct UpdateApplyResult {
    bool success = false;
    bool restartReady = false;
    QString summary;
    QString error;
    QString relaunchExecutable;
    QStringList logLines;
};

class SelfUpdateEngine
{
public:
    using ProgressCallback = std::function<void(int percent, const QString &stage)>;

    static constexpr const char *kDefaultReleasesApiUrl =
        "https://api.github.com/repos/NityGS/Nexoid/releases/latest";

    // Pure helpers (unit-tested)
    static QString normalizeVersion(const QString &raw);
    static int compareVersions(const QString &a, const QString &b);
    static ReleaseUpdateInfo parseGitHubReleaseJson(const QByteArray &jsonBytes,
                                                    const QString &currentVersion);
    static QString parseSha256Text(const QString &text);

    // Bilingual changelog helpers (pure/unit-tested)
    static QString extractChangelogSection(const QString &changelogMarkdown, const QString &tag);
    static QString localizedReleaseNotes(const QString &englishNotes,
                                         const QString &spanishChangelogMarkdown,
                                         const QString &tag,
                                         const QString &language);

    // Detects whether Nexoid is running as an AppImage, local compiled source build, or standalone binary.
    static UpdateEnvironment detectEnvironment();

    // Queries GitHub Releases API synchronously (intended to be called from a background QThread).
    static ReleaseUpdateInfo fetchLatestRelease(const QString &currentVersion,
                                                const QString &apiUrl = QString::fromLatin1(kDefaultReleasesApiUrl),
                                                bool fetchSpanishChangelog = true);

    // Downloads, SHA-256 verifies, and atomically replaces the running AppImage in place.
    static UpdateApplyResult applyAppImageUpdate(const UpdateEnvironment &env,
                                                 const ReleaseUpdateInfo &info,
                                                 const ProgressCallback &progressCb = {});

    // Pulls origin/main, builds Release, runs CTest, and installs to env.installPrefix.
    static UpdateApplyResult applySourceBuildUpdate(const UpdateEnvironment &env,
                                                    const ReleaseUpdateInfo &info,
                                                    const QString &sudoPassword,
                                                    const ProgressCallback &progressCb = {});

    // Spawns the updated AppImage or installed binary detached with clean environment before quitting.
    static bool relaunchApplication(const QString &executablePath, bool isAppImage);
};
