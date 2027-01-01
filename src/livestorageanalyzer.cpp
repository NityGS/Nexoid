#include "livestorageanalyzer.h"

#include <QByteArray>
#include <QCoreApplication>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>
#include <QXmlStreamReader>

namespace
{
constexpr qint64 kMaxInspectFileBytes = 256 * 1024;

bool isSensitiveKeyName(const QString &key)
{
    const QString low = key.toLower();
    static const QStringList needles = {
        QStringLiteral("password"),
        QStringLiteral("passwd"),
        QStringLiteral("secret"),
        QStringLiteral("token"),
        QStringLiteral("cookie"),
        QStringLiteral("apikey"),
        QStringLiteral("api_key"),
        QStringLiteral("api-key"),
        QStringLiteral("auth"),
        QStringLiteral("credential"),
        QStringLiteral("private_key"),
        QStringLiteral("privatekey"),
        QStringLiteral("passphrase"),
        QStringLiteral("access_key"),
        QStringLiteral("refresh"),
        QStringLiteral("bearer"),
        QStringLiteral("session_id"),
        QStringLiteral("sessionid"),
    };
    for (const QString &needle : needles) {
        if (low.contains(needle)) {
            return true;
        }
    }
    return false;
}

bool isSensitiveFileName(const QString &name)
{
    const QString low = name.toLower();
    return low.contains(QStringLiteral("token"))
           || low.contains(QStringLiteral("cookie"))
           || low.contains(QStringLiteral("secret"))
           || low.contains(QStringLiteral("credential"))
           || low.contains(QStringLiteral("password"))
           || low.contains(QStringLiteral("wallet"))
           || low.contains(QStringLiteral("keyring"))
           || low == QLatin1String("logins.json")
           || low == QLatin1String("login data")
           || low == QLatin1String(".netrc");
}

bool looksBinary(const QByteArray &data)
{
    const int checkLen = qMin<int>(data.size(), 4096);
    int nonPrintable = 0;
    for (int i = 0; i < checkLen; ++i) {
        const unsigned char c = static_cast<unsigned char>(data.at(i));
        if (c == 0) {
            return true;
        }
        if (c < 0x09 || (c > 0x0d && c < 0x20)) {
            ++nonPrintable;
        }
    }
    return checkLen > 0 && (nonPrintable * 10 > checkLen);
}

QByteArray stripJsonComments(const QByteArray &raw)
{
    QByteArray out;
    out.reserve(raw.size());
    bool inString = false;
    bool escape = false;
    bool inLineComment = false;
    bool inBlockComment = false;

    for (int i = 0; i < raw.size(); ++i) {
        const char c = raw.at(i);
        const char next = (i + 1 < raw.size()) ? raw.at(i + 1) : '\0';

        if (inLineComment) {
            if (c == '\n') {
                inLineComment = false;
                out.append(c);
            }
            continue;
        }
        if (inBlockComment) {
            if (c == '*' && next == '/') {
                inBlockComment = false;
                ++i;
            }
            continue;
        }
        if (inString) {
            out.append(c);
            if (escape) {
                escape = false;
            } else if (c == '\\') {
                escape = true;
            } else if (c == '"') {
                inString = false;
            }
            continue;
        }
        if (c == '"') {
            inString = true;
            out.append(c);
            continue;
        }
        if (c == '/' && next == '/') {
            inLineComment = true;
            ++i;
            continue;
        }
        if (c == '/' && next == '*') {
            inBlockComment = true;
            ++i;
            continue;
        }
        out.append(c);
    }
    return out;
}

QString formatKeyList(const QStringList &items, int limit = 6)
{
    if (items.isEmpty()) {
        return {};
    }
    QStringList head = items.mid(0, limit);
    QString text = head.join(QStringLiteral(", "));
    if (items.size() > limit) {
        text += QCoreApplication::translate("LiveStorageAnalyzer", ", +%1 more").arg(items.size() - limit);
    }
    return text;
}

QString summarizeJsonBytes(const QByteArray &data)
{
    QJsonDocument doc = QJsonDocument::fromJson(data);
    if (doc.isNull()) {
        doc = QJsonDocument::fromJson(stripJsonComments(data));
    }
    if (!doc.isObject()) {
        return {};
    }
    const QJsonObject obj = doc.object();
    QStringList keys;
    int redactedCount = 0;
    for (auto it = obj.begin(); it != obj.end(); ++it) {
        if (isSensitiveKeyName(it.key())) {
            ++redactedCount;
            continue;
        }
        keys.append(it.key());
    }
    keys.sort(Qt::CaseInsensitive);
    if (keys.isEmpty() && redactedCount == 0) {
        return {};
    }
    QString summary = keys.isEmpty()
        ? QCoreApplication::translate("LiveStorageAnalyzer", "JSON (%1 sensitive keys hidden)").arg(redactedCount)
        : QCoreApplication::translate("LiveStorageAnalyzer", "JSON keys: %1").arg(formatKeyList(keys, 6));
    if (!keys.isEmpty() && redactedCount > 0) {
        summary += QCoreApplication::translate("LiveStorageAnalyzer", " (%1 sensitive hidden)").arg(redactedCount);
    }
    return summary;
}

QString summarizeXmlBytes(const QByteArray &data)
{
    QXmlStreamReader xml(data);
    QString rootName;
    QStringList settingNames;
    QSet<QString> seen;
    int elements = 0;

    while (!xml.atEnd() && elements < 800) {
        xml.readNext();
        if (!xml.isStartElement()) {
            continue;
        }
        ++elements;
        const QString tag = xml.name().toString();
        if (rootName.isEmpty()) {
            rootName = tag;
            continue;
        }
        const QString attrName = xml.attributes().value(QStringLiteral("name")).toString().trimmed();
        if (!attrName.isEmpty() && !isSensitiveKeyName(attrName) && !seen.contains(attrName)) {
            seen.insert(attrName);
            settingNames.append(attrName);
        } else if (settingNames.size() < 6 && tag.size() >= 3
                   && tag != QLatin1String("Properties") && tag != QLatin1String("Item")
                   && !isSensitiveKeyName(tag) && !seen.contains(tag)) {
            seen.insert(tag);
            settingNames.append(tag);
        }
    }
    if (rootName.isEmpty()) {
        return {};
    }
    if (settingNames.isEmpty()) {
        return QStringLiteral("XML <%1>").arg(rootName);
    }
    return QStringLiteral("XML <%1>: %2").arg(rootName, formatKeyList(settingNames, 6));
}

QString summarizeIniOrTomlBytes(const QByteArray &data, bool isFlatpakOverride)
{
    const QString text = QString::fromUtf8(data);
    const QStringList lines = text.split(QLatin1Char('\n'));

    QStringList sections;
    QStringList keys;
    QStringList safeOverrideDirectives;
    QSet<QString> seenSections;
    QSet<QString> seenKeys;
    int redactedCount = 0;

    for (const QString &rawLine : lines) {
        const QString line = rawLine.trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#')) || line.startsWith(QLatin1Char(';'))) {
            continue;
        }
        if (line.startsWith(QLatin1Char('[')) && line.endsWith(QLatin1Char(']'))) {
            const QString sec = line.mid(1, line.size() - 2).trimmed();
            if (!sec.isEmpty() && !seenSections.contains(sec)) {
                seenSections.insert(sec);
                sections.append(QStringLiteral("[%1]").arg(sec));
            }
            continue;
        }
        const int eq = line.indexOf(QLatin1Char('='));
        if (eq <= 0) {
            continue;
        }
        QString key = line.left(eq).trimmed();
        // Strip Qt/KDE localized key suffix like Name[es]
        const int bracket = key.indexOf(QLatin1Char('['));
        if (bracket > 0) {
            key = key.left(bracket);
        }
        if (key.isEmpty()) {
            continue;
        }
        if (isSensitiveKeyName(key)) {
            ++redactedCount;
            continue;
        }
        if (isFlatpakOverride
            && (key == QLatin1String("filesystems") || key == QLatin1String("sockets")
                || key == QLatin1String("devices") || key == QLatin1String("shared")
                || key == QLatin1String("talk-name") || key == QLatin1String("own-name"))) {
            QString val = line.mid(eq + 1).trimmed();
            if (val.size() > 60) {
                val = val.left(57) + QStringLiteral("…");
            }
            safeOverrideDirectives.append(QStringLiteral("%1=%2").arg(key, val));
        }
        if (!seenKeys.contains(key)) {
            seenKeys.insert(key);
            keys.append(key);
        }
    }

    if (isFlatpakOverride && !safeOverrideDirectives.isEmpty()) {
        return QCoreApplication::translate("LiveStorageAnalyzer", "Permissions: %1")
            .arg(formatKeyList(safeOverrideDirectives, 4));
    }

    if (sections.isEmpty() && keys.isEmpty() && redactedCount == 0) {
        return {};
    }

    QStringList parts;
    if (!sections.isEmpty()) {
        parts << QCoreApplication::translate("LiveStorageAnalyzer", "Sections: %1")
                     .arg(formatKeyList(sections, 4));
    }
    if (!keys.isEmpty()) {
        parts << QCoreApplication::translate("LiveStorageAnalyzer", "Keys: %1")
                     .arg(formatKeyList(keys, 6));
    }
    if (redactedCount > 0) {
        parts << QCoreApplication::translate("LiveStorageAnalyzer", "%1 sensitive hidden")
                     .arg(redactedCount);
    }
    return parts.join(QStringLiteral(" · "));
}
bool isSafeCacheDirName(const QString &name)
{
    static const QSet<QString> exact = {
        QStringLiteral("cache"),
        QStringLiteral("caches"),
        QStringLiteral("code cache"),
        QStringLiteral("gpucache"),
        QStringLiteral("gpupersistentcache"),
        QStringLiteral("grshadercache"),
        QStringLiteral("shadercache"),
        QStringLiteral("dawnwebgpucache"),
        QStringLiteral("dawngraphitecache"),
        QStringLiteral("graphitedawncache"),
        QStringLiteral("mesa_shader_cache"),
        QStringLiteral("mesa_shader_cache_sf"),
        QStringLiteral("glcache"),
        QStringLiteral("vulkan-pipeline-cache"),
        QStringLiteral("component_crx_cache"),
        QStringLiteral("service worker"),
        QStringLiteral("crashpad"),
        QStringLiteral("crash reports"),
        QStringLiteral("crashes"),
        QStringLiteral("logs"),
        QStringLiteral("log"),
        QStringLiteral("profiler_data"),
        QStringLiteral("thumbnails"),
        QStringLiteral("tmp"),
        QStringLiteral("fontconfig"),
    };
    const QString low = name.toLower();
    return exact.contains(low)
           || low.endsWith(QStringLiteral("_cache"))
           || low.endsWith(QStringLiteral("-cache"))
           || low.endsWith(QStringLiteral("_logs"));
}

bool isAuthOrProfileIndicator(const QString &name)
{
    static const QSet<QString> indicators = {
        QStringLiteral("cookies"),
        QStringLiteral("cookies-journal"),
        QStringLiteral("local storage"),
        QStringLiteral("session storage"),
        QStringLiteral("login data"),
        QStringLiteral("login data for account"),
        QStringLiteral("bookmarks"),
        QStringLiteral("history"),
        QStringLiteral("extensions"),
        QStringLiteral("indexeddb"),
        QStringLiteral("web data"),
        QStringLiteral("profiles.ini"),
        QStringLiteral("places.sqlite"),
        QStringLiteral("logins.json"),
        QStringLiteral("key4.db"),
        QStringLiteral("cert9.db"),
        QStringLiteral("scenes"),
        QStringLiteral("profiles"),
        QStringLiteral("sessions"),
        QStringLiteral("sessions_encrypted"),
        QStringLiteral("sync data"),
        QStringLiteral("tokens.json"),
    };
    return indicators.contains(name.toLower());
}

bool isWalletOrKeyringFile(const QString &name)
{
    const QString low = name.toLower();
    return low.endsWith(QStringLiteral(".kwl"))
           || low.endsWith(QStringLiteral(".salt"))
           || low.contains(QStringLiteral("keyring"))
           || low.contains(QStringLiteral("wallet"));
}

bool isDatabaseFile(const QString &name)
{
    const QString low = name.toLower();
    return low.endsWith(QStringLiteral(".db"))
           || low.endsWith(QStringLiteral(".sqlite"))
           || low.endsWith(QStringLiteral(".sqlite3"));
}

bool isConfigLikeFile(const QString &name)
{
    const QString low = name.toLower();
    return low.endsWith(QStringLiteral(".conf"))
           || low.endsWith(QStringLiteral(".ini"))
           || low.endsWith(QStringLiteral(".json"))
           || low.endsWith(QStringLiteral(".jsonc"))
           || low.endsWith(QStringLiteral(".toml"))
           || low.endsWith(QStringLiteral(".yaml"))
           || low.endsWith(QStringLiteral(".yml"))
           || low.endsWith(QStringLiteral(".cfg"))
           || low.endsWith(QStringLiteral(".xml"))
           || low.endsWith(QStringLiteral("rc"))
           || low == QLatin1String("prefs")
           || low == QLatin1String("keyfile");
}

bool isNoiseSandboxEntry(const QString &name)
{
    static const QSet<QString> noise = {
        QStringLiteral("pulse"),
        QStringLiteral("ibus"),
        QStringLiteral("dconf"),
        QStringLiteral("user-dirs.dirs"),
        QStringLiteral("user-dirs.locale"),
        QStringLiteral("fontconfig"),
        QStringLiteral("tmp"),
    };
    return noise.contains(name.toLower());
}

bool isNonEmptyDir(const QString &dirPath)
{
    const QFileInfo fi(dirPath);
    if (!fi.isDir() || fi.isSymLink()) {
        return false;
    }
    QDirIterator it(dirPath, QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System);
    return it.hasNext();
}

QStringList topVisibleNamesFromList(const QFileInfoList &entries, int limit = 6)
{
    QStringList out;
    out.reserve(limit);
    for (const QFileInfo &fi : entries) {
        const QString n = fi.fileName();
        if (n.startsWith(QLatin1String("scoped_dir")) || n.startsWith(QLatin1String(".org.chromium"))) {
            continue;
        }
        out.append(fi.isDir() ? (n + QLatin1Char('/')) : n);
        if (out.size() >= limit) {
            break;
        }
    }
    return out;
}

bool isPlasmaBrowserIntegrationOverride(const QString &overridePath)
{
    QFile f(overridePath);
    if (!f.exists() || f.size() <= 0 || f.size() > 512) {
        return false;
    }
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return false;
    }
    const QString text = QString::fromUtf8(f.readAll());
    return text.contains(QStringLiteral("plasma-browser-integration"), Qt::CaseInsensitive)
           || text.contains(QStringLiteral("native-messaging-hosts"), Qt::CaseInsensitive);
}
} // namespace

QString LiveStorageAnalyzer::inspectConfigFileContent(const QString &filePath,
                                                      EntryCategory category)
{
    const QFileInfo fi(filePath);
    if (!fi.exists() || !fi.isFile() || fi.isSymLink() || fi.size() <= 0 || fi.size() > kMaxInspectFileBytes) {
        return {};
    }

    const QString name = fi.fileName();
    const QString low = name.toLower();

    if (isSensitiveFileName(name) || isWalletOrKeyringFile(name) || isDatabaseFile(name)) {
        return {};
    }

    const bool isOverride = (category == EntryCategory::FlatpakOverride);
    if (!isOverride && !isConfigLikeFile(name)) {
        return {};
    }

    QFile f(filePath);
    if (!f.open(QIODevice::ReadOnly)) {
        return {};
    }
    const QByteArray data = f.read(kMaxInspectFileBytes);
    if (data.isEmpty() || looksBinary(data)) {
        return {};
    }

    if (low.endsWith(QStringLiteral(".json")) || low.endsWith(QStringLiteral(".jsonc"))) {
        return summarizeJsonBytes(data);
    }
    if (low.endsWith(QStringLiteral(".xml"))) {
        return summarizeXmlBytes(data);
    }
    return summarizeIniOrTomlBytes(data, isOverride);
}

LiveStorageAnalyzer::PathInspection LiveStorageAnalyzer::inspectPath(const QString &absolutePath,
                                                                     EntryCategory category)
{
    PathInspection res;
    const QFileInfo fi(absolutePath);
    if (!fi.exists() && !fi.isSymLink()) {
        return res;
    }

    const QString baseName = fi.fileName();

    // Single file inspection
    if (!fi.isDir() || fi.isSymLink()) {
        res.fileContentSummary = inspectConfigFileContent(absolutePath, category);
        if (category == EntryCategory::FlatpakOverride) {
            if (isPlasmaBrowserIntegrationOverride(absolutePath)) {
                res.summary = QCoreApplication::translate(
                    "LiveStorageAnalyzer",
                    "Auto-generated by KDE plasma-browser-integration. Recommended to keep.");
            } else {
                res.summary = QCoreApplication::translate(
                    "LiveStorageAnalyzer",
                    "Per-app Flatpak sandbox permission overrides.");
            }
            return res;
        }
        if (isWalletOrKeyringFile(baseName)) {
            res.hasKeyringOrWallet = true;
            res.summary = QCoreApplication::translate(
                              "LiveStorageAnalyzer",
                              "CRITICAL: Encrypted wallet/keyring file (%1).")
                              .arg(baseName);
            return res;
        }
        if (isDatabaseFile(baseName)) {
            res.hasDatabase = true;
            res.summary = QCoreApplication::translate(
                              "LiveStorageAnalyzer",
                              "SQLite database file (%1).")
                              .arg(baseName);
            return res;
        }
        if (baseName.endsWith(QStringLiteral("staterc"), Qt::CaseInsensitive)) {
            res.summary = QCoreApplication::translate(
                              "LiveStorageAnalyzer",
                              "Saved window geometry and UI state (%1).")
                              .arg(baseName);
            return res;
        }
        if (baseName.startsWith(QStringLiteral("UserFeedback."))) {
            res.summary = QCoreApplication::translate(
                              "LiveStorageAnalyzer",
                              "Local KDE telemetry/usage counters (%1).")
                              .arg(baseName);
            return res;
        }
        if (baseName.endsWith(QStringLiteral(".log"), Qt::CaseInsensitive)) {
            res.summary = QCoreApplication::translate(
                              "LiveStorageAnalyzer",
                              "Application diagnostic log file (%1).")
                              .arg(baseName);
            return res;
        }
        if (isConfigLikeFile(baseName)) {
            res.summary = QCoreApplication::translate(
                              "LiveStorageAnalyzer",
                              "Configuration file (%1).")
                              .arg(baseName);
            return res;
        }
        res.summary = QCoreApplication::translate(
                          "LiveStorageAnalyzer",
                          "Application file (%1).")
                          .arg(baseName);
        return res;
    }

    // Directory inspection (up to 2 levels, strictly filenames — never reads file contents)
    QDir dir(absolutePath);
    const QFileInfoList level1 = dir.entryInfoList(
        QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden,
        QDir::DirsFirst | QDir::Name);

    QStringList configFiles;
    QStringList dbFiles;
    QStringList cacheDirs;
    QStringList authHits;
    bool hasGSettings = false;

    auto inspectNames = [&](const QFileInfoList &list) {
        for (const QFileInfo &entry : list) {
            const QString n = entry.fileName();
            if (isWalletOrKeyringFile(n)) {
                res.hasKeyringOrWallet = true;
            }
            if (isAuthOrProfileIndicator(n)) {
                res.hasAuthOrProfile = true;
                if (authHits.size() < 4 && !authHits.contains(n)) {
                    authHits.append(n);
                }
            }
            if (isDatabaseFile(n)) {
                res.hasDatabase = true;
                if (dbFiles.size() < 3 && !dbFiles.contains(n)) {
                    dbFiles.append(n);
                }
            }
            if (entry.isDir() && isSafeCacheDirName(n)) {
                if (cacheDirs.size() < 4 && !cacheDirs.contains(n)) {
                    cacheDirs.append(n + QLatin1Char('/'));
                }
            }
            if (n.compare(QStringLiteral("glib-2.0"), Qt::CaseInsensitive) == 0
                || n.compare(QStringLiteral("keyfile"), Qt::CaseInsensitive) == 0) {
                hasGSettings = true;
            }
            if (!entry.isDir() && isConfigLikeFile(n) && configFiles.size() < 4 && !configFiles.contains(n)) {
                configFiles.append(n);
            }
        }
    };

    inspectNames(level1);

    // Peek one level deeper (capped at 12 subdirs) to detect nested Chromium Default/, glib-2.0/settings, etc.
    int subdirsChecked = 0;
    for (const QFileInfo &entry : level1) {
        if (!entry.isDir() || entry.isSymLink()) {
            continue;
        }
        if (subdirsChecked >= 12) {
            break;
        }
        ++subdirsChecked;
        QDir sub(entry.absoluteFilePath());
        const QFileInfoList level2 = sub.entryInfoList(
            QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden,
            QDir::DirsFirst | QDir::Name);
        inspectNames(level2);
    }

    // Build concise human-readable description
    QStringList parts;
    if (res.hasKeyringOrWallet) {
        parts << QCoreApplication::translate(
            "LiveStorageAnalyzer",
            "CRITICAL: Encrypted keyring/wallet files");
    } else if (res.hasAuthOrProfile) {
        parts << QCoreApplication::translate(
                     "LiveStorageAnalyzer",
                     "User profile/session data (%1)")
                     .arg(authHits.join(QStringLiteral(", ")));
    } else if (category == EntryCategory::Cache || isSafeCacheDirName(baseName)) {
        if (!cacheDirs.isEmpty()) {
            parts << QCoreApplication::translate(
                         "LiveStorageAnalyzer",
                         "Cache & shaders (%1)")
                         .arg(cacheDirs.join(QStringLiteral(", ")));
        } else {
            parts << QCoreApplication::translate(
                "LiveStorageAnalyzer",
                "Application cache (regenerates automatically)");
        }
    } else if (hasGSettings && configFiles.size() <= 1 && !res.hasDatabase) {
        parts << QCoreApplication::translate(
            "LiveStorageAnalyzer",
            "GSettings preferences (glib-2.0/settings)");
    } else if (!dbFiles.isEmpty()) {
        parts << QCoreApplication::translate(
                     "LiveStorageAnalyzer",
                     "Database (%1)")
                     .arg(dbFiles.join(QStringLiteral(", ")));
    } else if (!configFiles.isEmpty()) {
        parts << QCoreApplication::translate(
                     "LiveStorageAnalyzer",
                     "Settings (%1)")
                     .arg(configFiles.join(QStringLiteral(", ")));
    }

    const QStringList topNames = topVisibleNamesFromList(level1, 5);
    if (!topNames.isEmpty()) {
        const QString listing = topNames.join(QStringLiteral(", "))
            + (level1.size() > topNames.size() ? QStringLiteral(", …") : QString());
        if (parts.isEmpty()) {
            parts << QCoreApplication::translate("LiveStorageAnalyzer", "Contains: %1").arg(listing);
        } else if (parts.size() == 1 && !res.hasAuthOrProfile && !res.hasKeyringOrWallet) {
            parts << QCoreApplication::translate("LiveStorageAnalyzer", "Items: %1").arg(listing);
        }
    }

    // Peek inside primary text config file in this folder (up to 2 levels deep, e.g. config.json, *.conf, glib-2.0/settings/keyfile)
    if (category == EntryCategory::Config || category == EntryCategory::State) {
        QString primaryConfigPath;
        for (const QFileInfo &entry : level1) {
            if (entry.isFile() && !entry.isSymLink() && isConfigLikeFile(entry.fileName()) && !isSensitiveFileName(entry.fileName())) {
                primaryConfigPath = entry.absoluteFilePath();
                break;
            }
        }
        if (primaryConfigPath.isEmpty()) {
            const QString gsettingsKeyfile = dir.filePath(QStringLiteral("glib-2.0/settings/keyfile"));
            if (QFileInfo::exists(gsettingsKeyfile)) {
                primaryConfigPath = gsettingsKeyfile;
            }
        }
        if (primaryConfigPath.isEmpty()) {
            int checked = 0;
            for (const QFileInfo &entry : level1) {
                if (!entry.isDir() || entry.isSymLink() || isNoiseSandboxEntry(entry.fileName())) {
                    continue;
                }
                if (++checked > 6) {
                    break;
                }
                QDir sub(entry.absoluteFilePath());
                const QFileInfoList subFiles = sub.entryInfoList(QDir::Files | QDir::Hidden, QDir::Name);
                for (const QFileInfo &sf : subFiles) {
                    if (isConfigLikeFile(sf.fileName()) && !isSensitiveFileName(sf.fileName())) {
                        primaryConfigPath = sf.absoluteFilePath();
                        break;
                    }
                }
                if (!primaryConfigPath.isEmpty()) {
                    break;
                }
            }
        }
        if (!primaryConfigPath.isEmpty()) {
            const QString parsed = inspectConfigFileContent(primaryConfigPath, category);
            if (!parsed.isEmpty()) {
                res.fileContentSummary = QStringLiteral("%1 → %2")
                    .arg(QFileInfo(primaryConfigPath).fileName(), parsed);
            }
        }
    }

    res.summary = parts.join(QStringLiteral(" · "));
    return res;
}

namespace
{
void analyzeIsolatedXdgRoot(DesktopAppInfo &app,
                            const QString &base,
                            bool includeStateDir,
                            QVector<AppDataPath> &out)
{
    const QString configDir = base + QStringLiteral("/config");
    const QString cacheDir = base + QStringLiteral("/cache");
    const QString stateDir = base + QStringLiteral("/state");
    const QString dataDir = base + QStringLiteral("/data");

    // 1. Inspect config/ deeply: Chromium/Electron/Firefox/OBS-like apps often store
    //    full user profiles & caches inside <base>/config/<subapp>/.
    if (isNonEmptyDir(configDir)) {
        QDir cfg(configDir);
        const QFileInfoList children = cfg.entryInfoList(
            QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden,
            QDir::DirsFirst | QDir::Name);

        bool splitConfigChildren = false;
        QVector<AppDataPath> splitItems;

        for (const QFileInfo &child : children) {
            const QString name = child.fileName();
            if (isNoiseSandboxEntry(name)) {
                continue;
            }
            const QString childPath = child.absoluteFilePath();
            if (child.isDir() && !child.isSymLink() && !isNonEmptyDir(childPath)) {
                continue;
            }

            const LiveStorageAnalyzer::PathInspection insp =
                LiveStorageAnalyzer::inspectPath(childPath, EntryCategory::Config);
            if (child.isDir() && !child.isSymLink() && (insp.hasAuthOrProfile || insp.hasKeyringOrWallet)) {
                splitConfigChildren = true;
                app.isSensitive = true;
                if (app.sensitiveReason.isEmpty()) {
                    app.sensitiveReason = QCoreApplication::translate(
                        "LiveStorageAnalyzer",
                        "Live scan detected login/profile data inside config/%1. "
                        "Only safe caches and standalone settings are checked by default.")
                        .arg(name);
                }

                // Extract safe cache subdirs and standalone settings files inside this profile dir.
                QDir sub(childPath);
                const QFileInfoList subEntries = sub.entryInfoList(
                    QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden,
                    QDir::DirsFirst | QDir::Name);
                for (const QFileInfo &se : subEntries) {
                    const QString sn = se.fileName();
                    const QString sp = se.absoluteFilePath();
                    if (se.isDir() && !se.isSymLink() && isSafeCacheDirName(sn) && isNonEmptyDir(sp)) {
                        AppDataPath cItem;
                        cItem.path = sp;
                        cItem.category = EntryCategory::Cache;
                        cItem.confidence = MatchConfidence::Exact;
                        cItem.isDirectory = true;
                        cItem.defaultSelected = true;
                        cItem.note = QCoreApplication::translate(
                            "LiveStorageAnalyzer",
                            "Auto-detected internal cache inside %1/ (safe to clear without logging out).")
                            .arg(name);
                        splitItems.append(cItem);
                    } else if (!se.isDir() && (sn == QLatin1String("settings.json")
                                               || sn == QLatin1String("global.ini")
                                               || sn == QLatin1String("user.ini")
                                               || sn == QLatin1String("config.json"))) {
                        AppDataPath sItem;
                        sItem.path = sp;
                        sItem.category = EntryCategory::Config;
                        sItem.confidence = MatchConfidence::Exact;
                        sItem.isDirectory = false;
                        sItem.defaultSelected = true;
                        sItem.note = QCoreApplication::translate(
                            "LiveStorageAnalyzer",
                            "Detected app settings file (%1).")
                            .arg(sn);
                        splitItems.append(sItem);
                    } else if (se.isDir() && !se.isSymLink() && sn == QLatin1String("Default")) {
                        // Peek inside Chromium Default/ for safe GPU/Service Worker caches
                        QDir defDir(sp);
                        for (const QString &cn : {QStringLiteral("GPUCache"),
                                                  QStringLiteral("DawnWebGPUCache"),
                                                  QStringLiteral("DawnGraphiteCache"),
                                                  QStringLiteral("Service Worker")}) {
                            const QString cp = defDir.filePath(cn);
                            if (isNonEmptyDir(cp)) {
                                AppDataPath cItem;
                                cItem.path = cp;
                                cItem.category = EntryCategory::Cache;
                                cItem.confidence = MatchConfidence::Exact;
                                cItem.isDirectory = true;
                                cItem.defaultSelected = true;
                                cItem.note = QCoreApplication::translate(
                                    "LiveStorageAnalyzer",
                                    "Auto-detected Chromium %1 cache (safe to clear).")
                                    .arg(cn);
                                splitItems.append(cItem);
                            }
                        }
                    }
                }

                // Mark the full profile folder itself as Data (unchecked by default!).
                AppDataPath profItem;
                profItem.path = childPath;
                profItem.category = EntryCategory::Data;
                profItem.confidence = MatchConfidence::Exact;
                profItem.isDirectory = true;
                profItem.defaultSelected = false;
                profItem.note = QCoreApplication::translate(
                    "LiveStorageAnalyzer",
                    "LIVE DETECTED PROFILE: %1")
                    .arg(insp.summary);
                profItem.contentSummary = insp.fileContentSummary;
                splitItems.append(profItem);
            }
        }

        if (splitConfigChildren) {
            out.append(splitItems);
        } else {
            const LiveStorageAnalyzer::PathInspection cfgInsp =
                LiveStorageAnalyzer::inspectPath(configDir, EntryCategory::Config);
            AppDataPath item;
            item.path = configDir;
            item.category = EntryCategory::Config;
            item.confidence = MatchConfidence::Exact;
            item.isDirectory = true;
            item.defaultSelected = true;
            item.note = cfgInsp.summary;
            item.contentSummary = cfgInsp.fileContentSummary;
            out.append(item);
        }
    }

    // 2. Cache directory
    if (isNonEmptyDir(cacheDir)) {
        const LiveStorageAnalyzer::PathInspection cacheInsp =
            LiveStorageAnalyzer::inspectPath(cacheDir, EntryCategory::Cache);
        AppDataPath item;
        item.path = cacheDir;
        item.category = EntryCategory::Cache;
        item.confidence = MatchConfidence::Exact;
        item.isDirectory = true;
        item.defaultSelected = true;
        item.note = cacheInsp.summary;
        item.contentSummary = cacheInsp.fileContentSummary;
        out.append(item);
    }

    // 3. State directory (used by isolated AppImage layout)
    if (includeStateDir && isNonEmptyDir(stateDir)) {
        const LiveStorageAnalyzer::PathInspection stateInsp =
            LiveStorageAnalyzer::inspectPath(stateDir, EntryCategory::State);
        AppDataPath item;
        item.path = stateDir;
        item.category = EntryCategory::State;
        item.confidence = MatchConfidence::Exact;
        item.isDirectory = true;
        item.defaultSelected = true;
        item.note = stateInsp.summary;
        item.contentSummary = stateInsp.fileContentSummary;
        out.append(item);
    }

    // 4. Data directory
    if (isNonEmptyDir(dataDir)) {
        const LiveStorageAnalyzer::PathInspection dataInsp =
            LiveStorageAnalyzer::inspectPath(dataDir, EntryCategory::Data);
        AppDataPath item;
        item.path = dataDir;
        item.category = EntryCategory::Data;
        item.confidence = MatchConfidence::Exact;
        item.isDirectory = true;
        item.defaultSelected = false;
        item.note = dataInsp.summary.isEmpty()
            ? QCoreApplication::translate(
                  "LiveStorageAnalyzer",
                  "Application data folder; may contain login sessions, profiles, or user files.")
            : dataInsp.summary;
        item.contentSummary = dataInsp.fileContentSummary;
        out.append(item);
    }
}
} // namespace

void LiveStorageAnalyzer::analyzeFlatpakLive(DesktopAppInfo &app,
                                             const QString &homeDir,
                                             QVector<AppDataPath> &out)
{
    if (app.flatpakId.isEmpty()) {
        return;
    }

    const QString base = homeDir + QStringLiteral("/.var/app/") + app.flatpakId;
    analyzeIsolatedXdgRoot(app, base, false, out);

    // 5. Per-app Flatpak override (never touches overrides/global)
    const QString overridePath = homeDir + QStringLiteral("/.local/share/flatpak/overrides/") + app.flatpakId;
    const QFileInfo ovInfo(overridePath);
    if (ovInfo.exists() && ovInfo.isFile() && ovInfo.size() > 0) {
        const PathInspection ovInsp = inspectPath(overridePath, EntryCategory::FlatpakOverride);
        AppDataPath item;
        item.path = overridePath;
        item.category = EntryCategory::FlatpakOverride;
        item.confidence = MatchConfidence::Exact;
        item.isDirectory = false;
        item.defaultSelected = false;
        item.note = ovInsp.summary;
        item.contentSummary = ovInsp.fileContentSummary;
        out.append(item);
    }
}

void LiveStorageAnalyzer::analyzeAppImageLive(DesktopAppInfo &app,
                                              QVector<AppDataPath> &out)
{
    if (app.appImageRootDir.isEmpty() || !QDir(app.appImageRootDir).exists()) {
        return;
    }
    analyzeIsolatedXdgRoot(app, QDir::cleanPath(app.appImageRootDir), true, out);
}

void LiveStorageAnalyzer::enrichResolvedPaths(DesktopAppInfo &app, QVector<AppDataPath> &paths)
{
    for (AppDataPath &item : paths) {
        // Exact Flatpak/AppImage items already ran inspectPath() inside analyzeIsolatedXdgRoot().
        if (item.confidence == MatchConfidence::Exact && !item.note.isEmpty()) {
            continue;
        }
        // Curated Cache/Data directories with a curated note don't extract fileContentSummary.
        if (item.confidence == MatchConfidence::Curated
            && !item.note.isEmpty()
            && item.isDirectory
            && (item.category == EntryCategory::Cache || item.category == EntryCategory::Data)) {
            continue;
        }

        const PathInspection insp = inspectPath(item.path, item.category);

        // Safety upgrade for heuristic matches: if a heuristically matched Config dir
        // actually holds logins/cookies/keyrings, demote it to Data so it's never checked by default!
        if (item.confidence == MatchConfidence::Heuristic
            && item.category == EntryCategory::Config
            && (insp.hasAuthOrProfile || insp.hasKeyringOrWallet)) {
            item.category = EntryCategory::Data;
            item.defaultSelected = false;
            app.isSensitive = true;
            if (app.sensitiveReason.isEmpty()) {
                app.sensitiveReason = QCoreApplication::translate(
                    "LiveStorageAnalyzer",
                    "Live scan detected sensitive profile/session files inside %1.")
                    .arg(QFileInfo(item.path).fileName());
            }
        }

        if (item.note.isEmpty() && !insp.summary.isEmpty()) {
            item.note = insp.summary;
        }
        if (!insp.fileContentSummary.isEmpty()) {
            item.contentSummary = insp.fileContentSummary;
        }
    }
}
