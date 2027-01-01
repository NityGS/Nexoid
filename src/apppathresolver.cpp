#include "apppathresolver.h"

#include "appimagemanager.h"
#include "livestorageanalyzer.h"

#include <QByteArray>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <algorithm>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace
{
EntryCategory parseCategory(const QString &name)
{
    const QString low = name.trimmed().toLower();
    if (low == QLatin1String("cache")) {
        return EntryCategory::Cache;
    }
    if (low == QLatin1String("state")) {
        return EntryCategory::State;
    }
    if (low == QLatin1String("data")) {
        return EntryCategory::Data;
    }
    if (low == QLatin1String("flatpak_override") || low == QLatin1String("override")) {
        return EntryCategory::FlatpakOverride;
    }
    return EntryCategory::Config;
}

QString cleanAbsolute(const QString &path)
{
    return QDir::cleanPath(QFileInfo(path).absoluteFilePath());
}

bool isGenericToken(const QString &token)
{
    static const QSet<QString> blocked = {
        QStringLiteral("app"),
        QStringLiteral("bin"),
        QStringLiteral("kde"),
        QStringLiteral("org"),
        QStringLiteral("com"),
        QStringLiteral("net"),
        QStringLiteral("gui"),
        QStringLiteral("run"),
        QStringLiteral("sh"),
        QStringLiteral("env"),
        QStringLiteral("xdg"),
        QStringLiteral("qt"),
        QStringLiteral("gtk"),
        QStringLiteral("client"),
        QStringLiteral("studio"),
        QStringLiteral("setup"),
        QStringLiteral("launcher"),
        QStringLiteral("settings"),
        QStringLiteral("system"),
        QStringLiteral("desktop"),
        QStringLiteral("plasma"),
        QStringLiteral("kwin"),
        QStringLiteral("fish"),
        QStringLiteral("icons"),
        QStringLiteral("trash"),
    };
    return token.size() < 3 || blocked.contains(token.toLower());
}

QStringList buildHeuristicTokens(const DesktopAppInfo &app)
{
    QStringList raw;
    if (!app.binaryName.isEmpty()) {
        raw << app.binaryName << app.binaryName.toLower();
    }
    if (!app.desktopId.isEmpty()) {
        raw << app.desktopId;
        const QString lastSegment = app.desktopId.section(QLatin1Char('.'), -1);
        if (!lastSegment.isEmpty()) {
            raw << lastSegment << lastSegment.toLower();
        }
    }
    if (!app.startupWMClass.isEmpty()) {
        raw << app.startupWMClass << app.startupWMClass.toLower();
    }
    if (!app.appImageSlug.isEmpty()) {
        raw << app.appImageSlug << app.appImageSlug.toLower();
    }
    // Single-word display name (e.g. "NaaFlash", "MControlCenter", "Telegram")
    const QString compactName = app.name.trimmed();
    if (!compactName.isEmpty() && !compactName.contains(QLatin1Char(' '))) {
        raw << compactName << compactName.toLower();
    }
    // Strip trailing version digit for KDE5/6 binaries like kwalletmanager5 -> kwalletmanager
    if (app.binaryName.size() > 4 && app.binaryName.back().isDigit()) {
        QString stripped = app.binaryName;
        while (!stripped.isEmpty() && stripped.back().isDigit()) {
            stripped.chop(1);
        }
        raw << stripped << stripped.toLower();
    }

    QStringList out;
    QSet<QString> seen;
    for (const QString &tok : raw) {
        const QString trimmed = tok.trimmed();
        if (isGenericToken(trimmed)) {
            continue;
        }
        if (trimmed.contains(QLatin1Char('/')) || trimmed.contains(QStringLiteral(".."))) {
            continue;
        }
        if (!seen.contains(trimmed)) {
            seen.insert(trimmed);
            out.append(trimmed);
        }
    }
    return out;
}
} // namespace

AppPathResolver::AppPathResolver(const QString &homeDir, const QString &appImageRootDir)
    : m_homeDir(cleanAbsolute(homeDir.isEmpty() ? QDir::homePath() : homeDir))
    , m_appImageRootDir(cleanAbsolute(appImageRootDir.isEmpty() ? AppImageManager::defaultRootDir() : appImageRootDir))
{
    m_alwaysProtectedPaths = {
        m_homeDir,
        cleanAbsolute(m_homeDir + QStringLiteral("/.config")),
        cleanAbsolute(m_homeDir + QStringLiteral("/.cache")),
        cleanAbsolute(m_homeDir + QStringLiteral("/.local")),
        cleanAbsolute(m_homeDir + QStringLiteral("/.local/share")),
        cleanAbsolute(m_homeDir + QStringLiteral("/.local/state")),
        cleanAbsolute(m_homeDir + QStringLiteral("/.local/share/Trash")),
        cleanAbsolute(m_homeDir + QStringLiteral("/.local/share/applications")),
        cleanAbsolute(m_homeDir + QStringLiteral("/.local/share/icons")),
        cleanAbsolute(m_homeDir + QStringLiteral("/.var")),
        cleanAbsolute(m_homeDir + QStringLiteral("/.var/app")),
        cleanAbsolute(m_homeDir + QStringLiteral("/.local/share/flatpak")),
        cleanAbsolute(m_homeDir + QStringLiteral("/.local/share/flatpak/overrides")),
        m_appImageRootDir,
    };
    loadRulesFromResource();
}

void AppPathResolver::loadRulesFromResource()
{
    Q_INIT_RESOURCE(rules);

    QFile file(QStringLiteral(":/rules/rules.json"));
    if (!file.open(QIODevice::ReadOnly)) {
        return;
    }

    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll());
    if (!doc.isObject()) {
        return;
    }
    const QJsonObject root = doc.object();

    const QJsonArray protectedArray = root.value(QStringLiteral("protectedPaths")).toArray();
    for (const QJsonValue &val : protectedArray) {
        const QString rel = val.toString().trimmed();
        if (!rel.isEmpty()) {
            m_protectedPaths.insert(cleanAbsolute(m_homeDir + QLatin1Char('/') + rel));
        }
    }

    const QJsonArray rulesArray = root.value(QStringLiteral("rules")).toArray();
    for (const QJsonValue &val : rulesArray) {
        const QJsonObject obj = val.toObject();
        CuratedRule rule;
        for (const QJsonValue &id : obj.value(QStringLiteral("desktopIds")).toArray()) {
            rule.desktopIds.append(id.toString().toLower());
        }
        for (const QJsonValue &bin : obj.value(QStringLiteral("binaries")).toArray()) {
            rule.binaries.append(bin.toString().toLower());
        }
        for (const QJsonValue &fp : obj.value(QStringLiteral("flatpakIds")).toArray()) {
            rule.flatpakIds.append(fp.toString().toLower());
        }
        rule.replaceGenericFlatpak = obj.value(QStringLiteral("replaceGenericFlatpak")).toBool(false);
        rule.sensitive = obj.value(QStringLiteral("sensitive")).toBool(false);
        rule.sensitiveReason = obj.value(QStringLiteral("sensitiveReason")).toString();
        rule.sensitiveReasonEs = obj.value(QStringLiteral("sensitiveReason_es")).toString();
        for (const QJsonValue &entryVal : obj.value(QStringLiteral("entries")).toArray()) {
            const QJsonObject eo = entryVal.toObject();
            CuratedEntry ce;
            ce.relativePath = eo.value(QStringLiteral("path")).toString().trimmed();
            ce.category = parseCategory(eo.value(QStringLiteral("category")).toString());
            ce.note = eo.value(QStringLiteral("note")).toString();
            ce.noteEs = eo.value(QStringLiteral("note_es")).toString();
            if (!ce.relativePath.isEmpty()) {
                rule.entries.append(ce);
            }
        }
        const int ruleIdx = m_rules.size();
        for (const QString &id : rule.desktopIds) {
            m_rulesByDesktopId[id].append(ruleIdx);
            if (rule.replaceGenericFlatpak) {
                m_replaceFlatpakByDesktopId.insert(id);
            }
        }
        for (const QString &bin : rule.binaries) {
            m_rulesByBinary[bin].append(ruleIdx);
        }
        for (const QString &fp : rule.flatpakIds) {
            m_rulesByFlatpakId[fp].append(ruleIdx);
            if (rule.replaceGenericFlatpak) {
                m_replaceFlatpakByFlatpakId.insert(fp);
            }
        }
        m_rules.append(std::move(rule));
    }
}

bool AppPathResolver::isAllowedAppImageDataPath(const QString &cleanedPath) const
{
    if (m_appImageRootDir.isEmpty()) {
        return false;
    }
    const QString rootPrefix = m_appImageRootDir + QLatin1Char('/');
    if (!cleanedPath.startsWith(rootPrefix)) {
        return false;
    }
    const QString rel = cleanedPath.mid(rootPrefix.size());
    const QStringList parts = rel.split(QLatin1Char('/'), Qt::SkipEmptyParts);
    if (parts.size() < 2) {
        return false; // Never allow /nexoidappimg or /nexoidappimg/<slug> itself
    }
    const QString &sub = parts.at(1);
    return sub == QLatin1String("config")
           || sub == QLatin1String("cache")
           || sub == QLatin1String("state")
           || sub == QLatin1String("data");
}

bool AppPathResolver::isProtectedPath(const QString &absolutePath, bool allowProtectedSystemPaths) const
{
    const QString cleaned = cleanAbsolute(absolutePath);
    if (m_alwaysProtectedPaths.contains(cleaned)) {
        return true;
    }

    if (!allowProtectedSystemPaths && m_protectedPaths.contains(cleaned)) {
        return true;
    }

    if (cleaned.size() > m_homeDir.size()
        && cleaned.startsWith(m_homeDir)
        && cleaned.at(m_homeDir.size()) == QLatin1Char('/')) {
        return false;
    }
    if (isAllowedAppImageDataPath(cleaned)) {
        return false;
    }
    return true;
}

bool AppPathResolver::defaultSelectionForCategory(EntryCategory category)
{
    return category == EntryCategory::Config
           || category == EntryCategory::Cache
           || category == EntryCategory::State;
}

void AppPathResolver::addCandidateIfExists(const QString &absolutePath,
                                           EntryCategory category,
                                           MatchConfidence confidence,
                                           const QString &note,
                                           QVector<AppDataPath> &out,
                                           bool allowProtectedPaths,
                                           bool forceUnchecked) const
{
    const QString cleaned = cleanAbsolute(absolutePath);
    if (isProtectedPath(cleaned, allowProtectedPaths)) {
        return;
    }

    const QFileInfo fi(cleaned);
    if (!fi.exists() && !fi.isSymLink()) {
        return;
    }

    // Ignore empty Flatpak/XDG directories? Keep existing directories if non-empty or config/data/cache
    // so users can see the exact location even if small, but skip completely empty 0-item dirs for
    // Flatpak subdirs that were never populated.
    if (fi.isDir() && !fi.isSymLink()) {
        QDirIterator it(cleaned, QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System);
        if (!it.hasNext()) {
            return;
        }
    }

    AppDataPath item;
    item.path = cleaned;
    item.category = category;
    item.confidence = confidence;
    item.isDirectory = fi.isDir() && !fi.isSymLink();
    item.isSymlink = fi.isSymLink();
    item.defaultSelected = (forceUnchecked || m_protectedPaths.contains(cleaned))
        ? false
        : defaultSelectionForCategory(category);
    item.note = note;
    out.append(item);
}

void AppPathResolver::resolveCurated(DesktopAppInfo &app,
                                     QVector<AppDataPath> &out,
                                     bool allowProtectedPaths) const
{
    const QString idLow = app.desktopId.toLower();
    const QString binLow = app.binaryName.toLower();
    const QString fpLow = app.flatpakId.toLower();
    const bool useEs = qApp && qApp->property("uiLanguage").toString() == QLatin1String("es_ES");

    QVector<int> matchedIndices;
    auto collectMatches = [&](const QHash<QString, QVector<int>> &index, const QString &key) {
        if (key.isEmpty()) {
            return;
        }
        const auto it = index.constFind(key);
        if (it == index.constEnd()) {
            return;
        }
        for (int idx : it.value()) {
            if (!matchedIndices.contains(idx)) {
                matchedIndices.append(idx);
            }
        }
    };
    collectMatches(m_rulesByDesktopId, idLow);
    collectMatches(m_rulesByBinary, binLow);
    collectMatches(m_rulesByFlatpakId, fpLow);
    if (matchedIndices.size() > 1) {
        std::sort(matchedIndices.begin(), matchedIndices.end());
    }

    for (int idx : matchedIndices) {
        const CuratedRule &rule = m_rules.at(idx);
        if (rule.sensitive) {
            app.isSensitive = true;
            const QString reason = (useEs && !rule.sensitiveReasonEs.isEmpty())
                ? rule.sensitiveReasonEs
                : rule.sensitiveReason;
            if (!reason.isEmpty()) {
                app.sensitiveReason = reason;
            }
        }
        for (const CuratedEntry &entry : rule.entries) {
            const QString absPath = m_homeDir + QLatin1Char('/') + entry.relativePath;
            const QString note = (useEs && !entry.noteEs.isEmpty()) ? entry.noteEs : entry.note;
            addCandidateIfExists(absPath,
                                 entry.category,
                                 MatchConfidence::Curated,
                                 note,
                                 out,
                                 allowProtectedPaths,
                                 app.isSystemDangerous);
        }
    }
}

AppPathResolver::HeuristicDirSnapshot AppPathResolver::buildHeuristicSnapshot() const
{
    auto indexDir = [](const QString &dirPath, bool dotPrefixOnly) -> HeuristicDirSnapshot::DirIndex {
        HeuristicDirSnapshot::DirIndex idx;
        idx.dirPath = dirPath;
        QDir dir(dirPath);
        if (!dir.exists()) {
            return idx;
        }
        const QStringList names = dir.entryList(QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden);
        idx.lowerToNames.reserve(names.size());
        for (const QString &name : names) {
            if (dotPrefixOnly) {
                if (!name.startsWith(QLatin1Char('.'))) {
                    continue;
                }
                idx.lowerToNames[name.mid(1).toLower()].append(name);
            } else {
                idx.lowerToNames[name.toLower()].append(name);
            }
        }
        return idx;
    };

    HeuristicDirSnapshot snap;
    snap.configDir = indexDir(m_homeDir + QStringLiteral("/.config"), false);
    snap.cacheDir = indexDir(m_homeDir + QStringLiteral("/.cache"), false);
    snap.stateDir = indexDir(m_homeDir + QStringLiteral("/.local/state"), false);
    snap.shareDir = indexDir(m_homeDir + QStringLiteral("/.local/share"), false);
    snap.kxmlguiDir = indexDir(m_homeDir + QStringLiteral("/.local/share/kxmlgui5"), false);
    snap.homeDotDir = indexDir(m_homeDir, true);
    return snap;
}

void AppPathResolver::resolveHeuristics(const DesktopAppInfo &app,
                                        QVector<AppDataPath> &out,
                                        bool allowProtectedPaths,
                                        const HeuristicDirSnapshot *snapshot) const
{
    const HeuristicDirSnapshot localSnap = snapshot ? HeuristicDirSnapshot() : buildHeuristicSnapshot();
    const HeuristicDirSnapshot &snap = snapshot ? *snapshot : localSnap;

    const QStringList tokens = buildHeuristicTokens(app);
    QSet<QString> lowerTokens;
    lowerTokens.reserve(tokens.size());
    for (const QString &tok : tokens) {
        lowerTokens.insert(tok.toLower());
    }

    auto matchIndexedDir = [&](const HeuristicDirSnapshot::DirIndex &idx,
                               EntryCategory cat,
                               const QStringList &suffixes) {
        if (idx.lowerToNames.isEmpty()) {
            return;
        }
        QSet<QString> matchedNames;
        auto probeKey = [&](const QString &key) {
            const auto it = idx.lowerToNames.constFind(key);
            if (it == idx.lowerToNames.constEnd()) {
                return;
            }
            for (const QString &entryName : it.value()) {
                if (matchedNames.contains(entryName)) {
                    continue;
                }
                matchedNames.insert(entryName);
                addCandidateIfExists(idx.dirPath + QLatin1Char('/') + entryName,
                                     cat,
                                     MatchConfidence::Heuristic,
                                     QString(),
                                     out,
                                     allowProtectedPaths,
                                     app.isSystemDangerous);
            }
        };
        for (const QString &tok : lowerTokens) {
            probeKey(tok);
            for (const QString &suf : suffixes) {
                probeKey(tok + suf);
            }
        }
    };

    static const QStringList kConfigSuffixes = {
        QStringLiteral("rc"),
        QStringLiteral(".conf"),
        QStringLiteral(".cfg"),
        QStringLiteral(".ini"),
        QStringLiteral(".json"),
        QStringLiteral(".toml"),
    };
    static const QStringList kStateSuffixes = {
        QStringLiteral("staterc"),
        QStringLiteral(".log"),
    };
    static const QStringList kHomeDotSuffixes = {
        QStringLiteral("rc"),
        QStringLiteral("-rc"),
    };
    static const QStringList kNoSuffixes;

    matchIndexedDir(snap.configDir, EntryCategory::Config, kConfigSuffixes);
    matchIndexedDir(snap.cacheDir, EntryCategory::Cache, kNoSuffixes);
    matchIndexedDir(snap.stateDir, EntryCategory::State, kStateSuffixes);
    matchIndexedDir(snap.shareDir, EntryCategory::Data, kNoSuffixes);
    matchIndexedDir(snap.kxmlguiDir, EntryCategory::Config, kNoSuffixes);
    matchIndexedDir(snap.homeDotDir, EntryCategory::Config, kHomeDotSuffixes);

    if (!app.desktopId.isEmpty()) {
        addCandidateIfExists(
            m_homeDir + QStringLiteral("/.local/state/UserFeedback.") + app.desktopId,
            EntryCategory::State,
            MatchConfidence::Heuristic,
            QString(),
            out,
            allowProtectedPaths,
            app.isSystemDangerous);
    }
}

void AppPathResolver::deduplicatePaths(QVector<AppDataPath> &paths)
{
    // Priority order: Exact > Curated > Heuristic so curated/exact notes win on duplicates.
    std::stable_sort(paths.begin(), paths.end(), [](const AppDataPath &a, const AppDataPath &b) {
        if (a.confidence != b.confidence) {
            return static_cast<int>(a.confidence) < static_cast<int>(b.confidence);
        }
        return a.path.size() < b.path.size();
    });

    QVector<AppDataPath> unique;
    QSet<QString> seenPaths;
    for (const AppDataPath &item : paths) {
        if (seenPaths.contains(item.path)) {
            continue;
        }
        bool coveredByParent = false;
        for (const AppDataPath &existing : unique) {
            if (existing.isDirectory
                && existing.category == item.category
                && item.path.startsWith(existing.path + QLatin1Char('/'))) {
                coveredByParent = true;
                break;
            }
        }
        if (coveredByParent) {
            continue;
        }
        seenPaths.insert(item.path);
        unique.append(item);
    }

    // Display order: Config -> Cache -> State -> Data -> FlatpakOverride, then alphabetical.
    std::sort(unique.begin(), unique.end(), [](const AppDataPath &a, const AppDataPath &b) {
        if (a.category != b.category) {
            return static_cast<int>(a.category) < static_cast<int>(b.category);
        }
        return a.path < b.path;
    });

    paths = unique;
}

void AppPathResolver::resolveInternal(DesktopAppInfo &app,
                                      bool allowProtectedPaths,
                                      const HeuristicDirSnapshot *snapshot) const
{
    QVector<AppDataPath> found;
    if (app.origin == AppOrigin::Flatpak) {
        const QString idLow = app.desktopId.toLower();
        const QString fpLow = app.flatpakId.toLower();
        const bool replacedByCurated =
            (!fpLow.isEmpty() && m_replaceFlatpakByFlatpakId.contains(fpLow))
            || (!idLow.isEmpty() && m_replaceFlatpakByDesktopId.contains(idLow));
        resolveCurated(app, found, allowProtectedPaths);
        if (!replacedByCurated) {
            LiveStorageAnalyzer::analyzeFlatpakLive(app, m_homeDir, found);
        }
    } else if (app.origin == AppOrigin::AppImage) {
        LiveStorageAnalyzer::analyzeAppImageLive(app, found);
        resolveCurated(app, found, allowProtectedPaths);
        resolveHeuristics(app, found, allowProtectedPaths, snapshot);
    } else {
        resolveCurated(app, found, allowProtectedPaths);
        resolveHeuristics(app, found, allowProtectedPaths, snapshot);
    }
    LiveStorageAnalyzer::enrichResolvedPaths(app, found);
    if (app.isSystemDangerous) {
        for (AppDataPath &p : found) {
            p.defaultSelected = false;
        }
    }
    deduplicatePaths(found);
    app.paths = std::move(found);
    app.totalSizeBytes = 0;
    app.sizesComputed = false;
}

void AppPathResolver::resolve(DesktopAppInfo &app, bool allowProtectedPaths) const
{
    resolveInternal(app, allowProtectedPaths, nullptr);
}

void AppPathResolver::resolveAll(QVector<DesktopAppInfo> &apps, bool allowProtectedPaths) const
{
    const HeuristicDirSnapshot snapshot = buildHeuristicSnapshot();
    for (DesktopAppInfo &app : apps) {
        resolveInternal(app, allowProtectedPaths, &snapshot);
    }
}

qint64 AppPathResolver::computePathSize(const QString &path,
                                        int *itemCount,
                                        const std::atomic_bool *cancelFlag)
{
    if (itemCount) {
        *itemCount = 0;
    }
    const QByteArray rootUtf8 = QFile::encodeName(path);
    if (rootUtf8.isEmpty()) {
        return 0;
    }

    struct stat rootSt {};
    if (::lstat(rootUtf8.constData(), &rootSt) != 0) {
        return 0;
    }
    if (S_ISLNK(rootSt.st_mode)) {
        if (itemCount) {
            *itemCount = 1;
        }
        return 0;
    }
    if (!S_ISDIR(rootSt.st_mode)) {
        if (itemCount) {
            *itemCount = 1;
        }
        return static_cast<qint64>(rootSt.st_size);
    }

    // Iterative POSIX opendir/readdir/fstatat walk: zero per-file QString/QFileInfo allocations,
    // never follows symlinks, and stays 100% portable across Void glibc & musl.
    qint64 total = 0;
    int count = 0;
    std::vector<std::string> stack;
    stack.reserve(64);
    stack.emplace_back(rootUtf8.constData(), static_cast<std::size_t>(rootUtf8.size()));

    while (!stack.empty()) {
        if (cancelFlag && cancelFlag->load(std::memory_order_relaxed)) {
            break;
        }
        std::string curDir = std::move(stack.back());
        stack.pop_back();

        DIR *dir = ::opendir(curDir.c_str());
        if (!dir) {
            continue;
        }
        const int dfd = ::dirfd(dir);
        struct dirent *ent = nullptr;
        while ((ent = ::readdir(dir)) != nullptr) {
            if (cancelFlag && cancelFlag->load(std::memory_order_relaxed)) {
                break;
            }
            const char *name = ent->d_name;
            if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) {
                continue;
            }

            struct stat st {};
            if (dfd >= 0) {
                if (::fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
                    continue;
                }
            } else {
                std::string child = curDir;
                if (!child.empty() && child.back() != '/') {
                    child.push_back('/');
                }
                child.append(name);
                if (::lstat(child.c_str(), &st) != 0) {
                    continue;
                }
            }

            if (S_ISDIR(st.st_mode)) {
                std::string child = curDir;
                if (!child.empty() && child.back() != '/') {
                    child.push_back('/');
                }
                child.append(name);
                stack.push_back(std::move(child));
            } else {
                if (S_ISREG(st.st_mode)) {
                    total += static_cast<qint64>(st.st_size);
                }
                ++count;
            }
        }
        ::closedir(dir);
    }

    if (itemCount) {
        *itemCount = count;
    }
    return total;
}
