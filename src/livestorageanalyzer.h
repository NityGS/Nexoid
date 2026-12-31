#pragma once

#include "appinfo.h"

#include <QString>
#include <QVector>

class LiveStorageAnalyzer
{
public:
    struct PathInspection {
        QString summary;               // Human-readable description of real files/folders inside
        QString fileContentSummary;    // Live parsed sections/keys inside config files (secrets redacted)
        bool hasAuthOrProfile = false; // Cookies, Local Storage, Login Data, Bookmarks, profiles.ini, etc.
        bool hasKeyringOrWallet = false;
        bool hasDatabase = false;
    };

    // Inspect a single file or directory (safely reads text config keys/sections, never exposes secrets).
    static PathInspection inspectPath(const QString &absolutePath, EntryCategory category);

    // Safely summarize sections/keys inside a single structured text config file (INI/rc/conf/JSON/JSONC/TOML/XML).
    static QString inspectConfigFileContent(const QString &filePath, EntryCategory category);

    // Deeply analyze an uncurated Flatpak (~/.var/app/<id>/) by inspecting its real
    // config/cache/data layout and splitting safe caches from sensitive profiles automatically.
    static void analyzeFlatpakLive(DesktopAppInfo &app,
                                   const QString &homeDir,
                                   QVector<AppDataPath> &out);

    // Deeply analyze a Nexoid-managed AppImage's isolated storage directory
    // (/nexoidappimg/<slug>/{config,cache,state,data}) with the same profile/cache intelligence.
    static void analyzeAppImageLive(DesktopAppInfo &app,
                                    QVector<AppDataPath> &out);

    // Enrich any resolved AppDataPath entries that have no curated note (or append live
    // top-item details) and promote sensitive/auth folders if detected live.
    static void enrichResolvedPaths(DesktopAppInfo &app, QVector<AppDataPath> &paths);
};
