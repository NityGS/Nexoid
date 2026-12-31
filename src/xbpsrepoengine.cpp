#include "xbpsrepoengine.h"

#include "apppathresolver.h"
#include "desktopappscanner.h"
#include "kderefreshengine.h"
#include "orphanscanner.h"
#include "resetengine.h"
#include "uninstallengine.h"

#include <QDir>
#include <QDirIterator>
#include <QFileInfo>
#include <QProcess>
#include <QRegularExpression>
#include <QSet>
#include <QStandardPaths>
#include <QUrl>

#include <algorithm>
#include <cmath>
#include <limits>
#include <utility>

namespace
{
bool isValidPkgToken(const QString &pkg)
{
    if (pkg.isEmpty() || pkg.startsWith(QLatin1Char('-'))) {
        return false;
    }
    static const QRegularExpression re(QStringLiteral("^[A-Za-z0-9._+@:-]+$"));
    return re.match(pkg).hasMatch();
}

QSet<QString> snapshotSystemDesktopEntries()
{
    QSet<QString> entries;
    for (const QString &dirPath : {QStringLiteral("/usr/share/applications"),
                                   QStringLiteral("/usr/local/share/applications")}) {
        QDir d(dirPath);
        if (!d.exists()) {
            continue;
        }
        const QStringList files = d.entryList({QStringLiteral("*.desktop")}, QDir::Files);
        for (const QString &f : files) {
            entries.insert(dirPath + QLatin1Char('/') + f);
        }
    }
    return entries;
}

QStringList findDesktopEntriesInPackages(const QStringList &packages)
{
    QStringList found;
    const QString xbpsQuery = QStandardPaths::findExecutable(QStringLiteral("xbps-query"));
    if (xbpsQuery.isEmpty()) {
        return found;
    }
    for (const QString &pkg : packages) {
        QProcess proc;
        proc.start(xbpsQuery, {QStringLiteral("-f"), pkg});
        if (!proc.waitForFinished(10000)) {
            proc.kill();
            proc.waitForFinished(1000);
            continue;
        }
        if (proc.exitCode() != 0) {
            continue;
        }
        const QString out = QString::fromUtf8(proc.readAllStandardOutput());
        const QStringList lines = out.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
        for (const QString &raw : lines) {
            QString path = raw.trimmed();
            const int arrow = path.indexOf(QStringLiteral(" -> "));
            if (arrow > 0) {
                path = path.left(arrow).trimmed();
            }
            if ((path.startsWith(QStringLiteral("/usr/share/applications/"))
                 || path.startsWith(QStringLiteral("/usr/local/share/applications/")))
                && path.endsWith(QStringLiteral(".desktop"), Qt::CaseInsensitive)
                && !found.contains(path)) {
                found.append(path);
            }
        }
    }
    return found;
}

struct PreRemovePackageSnapshot {
    QString pkgName;
    QStringList desktopIds;
    QStringList desktopFiles;
    QStringList binaries;
    QStringList candidateSystemDirs;
    bool hasDesktopFile = false;
};

PreRemovePackageSnapshot inspectPackageFilesBeforeRemoval(const QString &pkgName)
{
    PreRemovePackageSnapshot snap;
    snap.pkgName = pkgName;

    const QString xbpsQuery = QStandardPaths::findExecutable(QStringLiteral("xbps-query"));
    if (xbpsQuery.isEmpty()) {
        return snap;
    }

    QProcess proc;
    proc.start(xbpsQuery, {QStringLiteral("-f"), pkgName});
    if (!proc.waitForFinished(10000)) {
        proc.kill();
        proc.waitForFinished(1000);
        return snap;
    }
    if (proc.exitCode() != 0) {
        return snap;
    }

    QSet<QString> seenDirs;
    const QString out = QString::fromUtf8(proc.readAllStandardOutput());
    const QStringList lines = out.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    for (const QString &raw : lines) {
        QString filePath = raw.trimmed();
        const int arrow = filePath.indexOf(QStringLiteral(" -> "));
        if (arrow > 0) {
            filePath = filePath.left(arrow).trimmed();
        }
        if (!filePath.startsWith(QLatin1Char('/'))) {
            continue;
        }
        filePath = QDir::cleanPath(filePath);

        if ((filePath.startsWith(QStringLiteral("/usr/share/applications/"))
             || filePath.startsWith(QStringLiteral("/usr/local/share/applications/")))
            && filePath.endsWith(QStringLiteral(".desktop"), Qt::CaseInsensitive)) {
            snap.hasDesktopFile = true;
            if (!snap.desktopFiles.contains(filePath)) {
                snap.desktopFiles.append(filePath);
            }
            QString stem = QFileInfo(filePath).fileName();
            stem.chop(8);
            if (!stem.isEmpty() && !snap.desktopIds.contains(stem)) {
                snap.desktopIds.append(stem);
            }
        } else if (filePath.startsWith(QStringLiteral("/usr/bin/"))
                   || filePath.startsWith(QStringLiteral("/usr/sbin/"))) {
            const QString bin = QFileInfo(filePath).fileName();
            if (!bin.isEmpty() && !snap.binaries.contains(bin)) {
                snap.binaries.append(bin);
            }
        }

        QString parent = QFileInfo(filePath).path();
        while (!parent.isEmpty() && parent != QLatin1String("/")) {
            if (!XbpsRepoEngine::isSafeEmptySystemDir(parent)) {
                break;
            }
            if (!seenDirs.contains(parent)) {
                seenDirs.insert(parent);
                snap.candidateSystemDirs.append(parent);
            }
            const QString next = QFileInfo(parent).path();
            if (next == parent) {
                break;
            }
            parent = next;
        }
    }

    return snap;
}

bool isDirectoryOwnedByAnyXbpsPkg(const QString &dirPath)
{
    const QString xbpsQuery = QStandardPaths::findExecutable(QStringLiteral("xbps-query"));
    if (xbpsQuery.isEmpty()) {
        return true;
    }
    QProcess proc;
    proc.start(xbpsQuery, {QStringLiteral("-o"), dirPath});
    if (!proc.waitForFinished(3000)) {
        proc.kill();
        return true;
    }
    return proc.exitCode() == 0 && !QString::fromUtf8(proc.readAllStandardOutput()).trimmed().isEmpty();
}

bool isDirectoryStrictlyEmpty(const QString &dirPath)
{
    const QFileInfo fi(dirPath);
    if (!fi.exists() || !fi.isDir() || fi.isSymLink()) {
        return false;
    }
    return !QDirIterator(dirPath, QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System).hasNext();
}

bool isUserXdgRoot(const QString &cleanedPath, const QString &homeDir)
{
    static const QStringList roots = {
        QString(),
        QStringLiteral("/.config"),
        QStringLiteral("/.cache"),
        QStringLiteral("/.local"),
        QStringLiteral("/.local/share"),
        QStringLiteral("/.local/state"),
        QStringLiteral("/.local/share/applications"),
        QStringLiteral("/.local/share/icons"),
        QStringLiteral("/.local/share/Trash"),
        QStringLiteral("/.local/share/flatpak"),
        QStringLiteral("/.local/share/flatpak/overrides"),
        QStringLiteral("/.var"),
        QStringLiteral("/.var/app"),
    };
    for (const QString &r : roots) {
        if (cleanedPath == QDir::cleanPath(homeDir + r)) {
            return true;
        }
    }
    return false;
}
} // namespace

qint64 XbpsRepoEngine::parseSizeToBytes(const QString &text)
{
    static const QRegularExpression re(QStringLiteral(R"(^\s*([0-9]+(?:[.,][0-9]+)?)\s*([A-Za-z]*)\s*$)"));
    const QRegularExpressionMatch m = re.match(text);
    if (!m.hasMatch()) {
        return -1;
    }

    QString numStr = m.captured(1);
    numStr.replace(QLatin1Char(','), QLatin1Char('.'));
    bool ok = false;
    const double value = numStr.toDouble(&ok);
    if (!ok || !std::isfinite(value) || value < 0.0) {
        return -1;
    }

    const QString unit = m.captured(2).toLower();
    double multiplier = 1.0;
    if (unit.isEmpty() || unit == QLatin1String("b") || unit == QLatin1String("byte") || unit == QLatin1String("bytes")) {
        multiplier = 1.0;
    } else if (unit == QLatin1String("k") || unit == QLatin1String("kb") || unit == QLatin1String("kib")
               || unit == QLatin1String("kilobyte") || unit == QLatin1String("kilobytes")) {
        multiplier = 1024.0;
    } else if (unit == QLatin1String("m") || unit == QLatin1String("mb") || unit == QLatin1String("mib")
               || unit == QLatin1String("megabyte") || unit == QLatin1String("megabytes")) {
        multiplier = 1024.0 * 1024.0;
    } else if (unit == QLatin1String("g") || unit == QLatin1String("gb") || unit == QLatin1String("gib")
               || unit == QLatin1String("gigabyte") || unit == QLatin1String("gigabytes")) {
        multiplier = 1024.0 * 1024.0 * 1024.0;
    } else if (unit == QLatin1String("t") || unit == QLatin1String("tb") || unit == QLatin1String("tib")
               || unit == QLatin1String("terabyte") || unit == QLatin1String("terabytes")) {
        multiplier = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    } else {
        return -1;
    }

    const double scaled = value * multiplier;
    if (!std::isfinite(scaled) || scaled >= static_cast<double>(std::numeric_limits<qint64>::max())) {
        return -1;
    }
    return static_cast<qint64>(std::llround(scaled));
}

QString XbpsRepoEngine::formatByteSize(qint64 bytes)
{
    if (bytes <= 0) {
        return QStringLiteral("0 B");
    }
    if (bytes < 1024) {
        return QStringLiteral("%1 B").arg(bytes);
    }

    static const QString kUnits[] = {
        QStringLiteral("KB"),
        QStringLiteral("MB"),
        QStringLiteral("GB"),
        QStringLiteral("TB"),
    };
    double val = static_cast<double>(bytes) / 1024.0;
    int unitIdx = 0;
    while (val >= 1023.95 && unitIdx < 3) {
        val /= 1024.0;
        ++unitIdx;
    }
    return QStringLiteral("%1 %2").arg(QString::number(val, 'f', 1), kUnits[unitIdx]);
}

QString XbpsRepoEngine::friendlyRepoLabel(const QString &repoUrl)
{
    QString trimmed = repoUrl.trimmed();
    while (trimmed.endsWith(QLatin1Char('/')) && trimmed.size() > 1) {
        trimmed.chop(1);
    }
    if (trimmed.isEmpty()) {
        return QStringLiteral("unknown");
    }

    const QString low = trimmed.toLower();
    if (low.endsWith(QStringLiteral("/multilib/nonfree"))) {
        return QStringLiteral("multilib/nonfree");
    }
    if (low.endsWith(QStringLiteral("/multilib/debug"))) {
        return QStringLiteral("multilib/debug");
    }
    if (low.endsWith(QStringLiteral("/multilib"))) {
        return QStringLiteral("multilib");
    }
    if (low.endsWith(QStringLiteral("/nonfree"))) {
        return QStringLiteral("nonfree");
    }
    if (low.endsWith(QStringLiteral("/debug"))) {
        return QStringLiteral("debug");
    }
    if (low.endsWith(QStringLiteral("/musl/nonfree"))) {
        return QStringLiteral("musl/nonfree");
    }
    if (low.endsWith(QStringLiteral("/musl"))) {
        return QStringLiteral("musl");
    }
    if (low.endsWith(QStringLiteral("/current"))) {
        return QStringLiteral("current");
    }

    const QUrl url(trimmed);
    const QString path = url.isValid() && !url.scheme().isEmpty() ? url.path() : trimmed;
    const QStringList parts = path.split(QLatin1Char('/'), Qt::SkipEmptyParts);
    if (parts.size() >= 2) {
        return parts.at(parts.size() - 2) + QLatin1Char('/') + parts.last();
    }
    if (!parts.isEmpty()) {
        return parts.last();
    }
    return url.host().isEmpty() ? trimmed : url.host();
}

bool XbpsRepoEngine::isDevOrLibPackage(const QString &pkgName)
{
    const QStringView sv = QStringView(pkgName).trimmed();
    if (sv.isEmpty()) {
        return false;
    }
    static constexpr QLatin1StringView kDevSuffixes[] = {
        QLatin1StringView("-devel"),
        QLatin1StringView("-dbg"),
        QLatin1StringView("-32bit"),
        QLatin1StringView("-doc"),
        QLatin1StringView("-docs"),
        QLatin1StringView("-headers"),
        QLatin1StringView("-static"),
    };
    for (QLatin1StringView suf : kDevSuffixes) {
        if (sv.endsWith(suf, Qt::CaseInsensitive)) {
            return true;
        }
    }
    if (sv.startsWith(QLatin1StringView("lib"), Qt::CaseInsensitive)
        && !sv.startsWith(QLatin1StringView("libreoffice"), Qt::CaseInsensitive)
        && !sv.startsWith(QLatin1StringView("librewolf"), Qt::CaseInsensitive)) {
        return true;
    }
    return false;
}

bool XbpsRepoEngine::isSafeEmptySystemDir(const QString &dirPath)
{
    if (dirPath.isEmpty() || !dirPath.startsWith(QLatin1Char('/')) || dirPath.contains(QStringLiteral(".."))) {
        return false;
    }
    const QString cleaned = QDir::cleanPath(dirPath);

    static const QSet<QString> forbiddenExact = {
        QStringLiteral("/"),
        QStringLiteral("/etc"),
        QStringLiteral("/etc/sv"),
        QStringLiteral("/etc/xbps.d"),
        QStringLiteral("/etc/xdg"),
        QStringLiteral("/etc/xdg/autostart"),
        QStringLiteral("/etc/conf.d"),
        QStringLiteral("/etc/default"),
        QStringLiteral("/etc/dbus-1"),
        QStringLiteral("/etc/dbus-1/system.d"),
        QStringLiteral("/etc/fonts"),
        QStringLiteral("/etc/fonts/conf.d"),
        QStringLiteral("/etc/fonts/conf.avail"),
        QStringLiteral("/etc/pam.d"),
        QStringLiteral("/etc/profile.d"),
        QStringLiteral("/etc/security"),
        QStringLiteral("/etc/security/limits.d"),
        QStringLiteral("/etc/sysctl.d"),
        QStringLiteral("/etc/modules-load.d"),
        QStringLiteral("/etc/udev"),
        QStringLiteral("/etc/udev/rules.d"),
        QStringLiteral("/usr"),
        QStringLiteral("/usr/bin"),
        QStringLiteral("/usr/sbin"),
        QStringLiteral("/usr/lib"),
        QStringLiteral("/usr/lib32"),
        QStringLiteral("/usr/lib64"),
        QStringLiteral("/usr/libexec"),
        QStringLiteral("/usr/include"),
        QStringLiteral("/usr/share"),
        QStringLiteral("/usr/share/applications"),
        QStringLiteral("/usr/share/icons"),
        QStringLiteral("/usr/share/icons/hicolor"),
        QStringLiteral("/usr/share/pixmaps"),
        QStringLiteral("/usr/share/man"),
        QStringLiteral("/usr/share/doc"),
        QStringLiteral("/usr/share/licenses"),
        QStringLiteral("/usr/share/locale"),
        QStringLiteral("/usr/share/metainfo"),
        QStringLiteral("/usr/share/mime"),
        QStringLiteral("/usr/share/pkgconfig"),
        QStringLiteral("/usr/share/dbus-1"),
        QStringLiteral("/usr/share/dbus-1/services"),
        QStringLiteral("/usr/share/dbus-1/system-services"),
        QStringLiteral("/usr/share/polkit-1"),
        QStringLiteral("/usr/share/polkit-1/actions"),
        QStringLiteral("/usr/share/knotifications6"),
        QStringLiteral("/usr/share/bash-completion"),
        QStringLiteral("/usr/share/bash-completion/completions"),
        QStringLiteral("/usr/share/fish"),
        QStringLiteral("/usr/share/fish/vendor_completions.d"),
        QStringLiteral("/usr/share/zsh"),
        QStringLiteral("/usr/share/zsh/site-functions"),
        QStringLiteral("/var"),
        QStringLiteral("/var/lib"),
        QStringLiteral("/var/cache"),
        QStringLiteral("/var/log"),
        QStringLiteral("/var/service"),
        QStringLiteral("/var/db"),
        QStringLiteral("/var/db/xbps"),
        QStringLiteral("/opt"),
    };
    if (forbiddenExact.contains(cleaned)) {
        return false;
    }

    static const QStringList allowedParents = {
        QStringLiteral("/etc/"),
        QStringLiteral("/usr/share/"),
        QStringLiteral("/usr/lib/"),
        QStringLiteral("/usr/libexec/"),
        QStringLiteral("/var/lib/"),
        QStringLiteral("/var/cache/"),
        QStringLiteral("/opt/"),
    };
    for (const QString &pref : allowedParents) {
        if (cleaned.startsWith(pref) && cleaned.size() > pref.size()) {
            if (cleaned.startsWith(QStringLiteral("/usr/share/icons/"))
                || cleaned.startsWith(QStringLiteral("/usr/share/locale/"))
                || cleaned.startsWith(QStringLiteral("/usr/share/man/"))
                || cleaned.startsWith(QStringLiteral("/usr/share/mime/"))
                || cleaned.startsWith(QStringLiteral("/usr/lib/pkgconfig"))) {
                return false;
            }
            return true;
        }
    }
    return false;
}

void XbpsRepoEngine::splitPkgVer(const QString &pkgver, QString *nameOut, QString *versionOut)
{
    const int dash = pkgver.lastIndexOf(QLatin1Char('-'));
    if (dash > 0 && dash + 1 < pkgver.size()) {
        if (nameOut) {
            *nameOut = pkgver.left(dash);
        }
        if (versionOut) {
            *versionOut = pkgver.mid(dash + 1);
        }
    } else {
        if (nameOut) {
            *nameOut = pkgver;
        }
        if (versionOut) {
            versionOut->clear();
        }
    }
}

QVector<XbpsRepoInfo> XbpsRepoEngine::parseRepoListOutput(const QString &output)
{
    QVector<XbpsRepoInfo> repos;
    const QStringList lines = output.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    // Format: "14850 https://repo-fastly.voidlinux.org/current (Staged) (RSA signed)"
    // or      "   67 https://repo-fastly.voidlinux.org/current/nonfree (RSA signed)"
    static const QRegularExpression re(QStringLiteral("^\\s*(\\d+)\\s+(\\S+)(.*)$"));

    for (const QString &rawLine : lines) {
        const QRegularExpressionMatch m = re.match(rawLine);
        if (!m.hasMatch()) {
            continue;
        }
        XbpsRepoInfo info;
        info.packageCount = m.captured(1).toInt();
        info.url = m.captured(2).trimmed();
        const QString tail = m.captured(3);
        info.rsaSigned = tail.contains(QStringLiteral("RSA signed"), Qt::CaseInsensitive);
        info.staged = tail.contains(QStringLiteral("Staged"), Qt::CaseInsensitive);
        info.label = friendlyRepoLabel(info.url);
        repos.append(info);
    }
    return repos;
}

QVector<XbpsPackageEntry> XbpsRepoEngine::parseRepoPackagesOutput(const QString &output,
                                                                  const QString &repoLabel,
                                                                  const QString &repoUrl)
{
    QVector<XbpsPackageEntry> entries;
    const QStringList lines = output.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    entries.reserve(lines.size());

    // Format: "[*] fastfetch-2.72.0_1   System information fetching tool"
    // or      "[-] 7zip-unrar-26.06_1   File archiver with a high compression ratio"
    for (const QString &line : lines) {
        if (line.size() < 5 || line.at(0) != QLatin1Char('[') || line.at(2) != QLatin1Char(']')) {
            continue;
        }
        const QChar stateChar = line.at(1);
        const bool installed = (stateChar == QLatin1Char('*'));

        int pos = 3;
        while (pos < line.size() && line.at(pos).isSpace()) {
            ++pos;
        }
        if (pos >= line.size()) {
            continue;
        }
        int endPkg = pos;
        while (endPkg < line.size() && !line.at(endPkg).isSpace()) {
            ++endPkg;
        }
        const QString pkgver = line.mid(pos, endPkg - pos);
        if (pkgver.isEmpty()) {
            continue;
        }

        int descPos = endPkg;
        while (descPos < line.size() && line.at(descPos).isSpace()) {
            ++descPos;
        }
        const QString shortDesc = descPos < line.size() ? line.mid(descPos).trimmed() : QString();

        XbpsPackageEntry entry;
        entry.pkgver = pkgver;
        splitPkgVer(pkgver, &entry.name, &entry.version);
        entry.shortDesc = shortDesc;
        entry.repoLabel = repoLabel;
        entry.repoUrl = repoUrl;
        entry.installed = installed;
        entry.isDevOrLib = isDevOrLibPackage(entry.name);
        entries.append(std::move(entry));
    }

    return entries;
}

XbpsPackageDetails XbpsRepoEngine::parsePackageShowOutput(const QString &output)
{
    XbpsPackageDetails d;
    const QStringList lines = output.split(QLatin1Char('\n'));
    QString activeListKey;

    for (const QString &rawLine : lines) {
        if (rawLine.isEmpty()) {
            continue;
        }
        if (rawLine.startsWith(QLatin1Char('\t')) || rawLine.startsWith(QStringLiteral("  "))) {
            const QString val = rawLine.trimmed();
            if (!val.isEmpty()) {
                if (activeListKey == QLatin1String("run_depends")) {
                    d.runDepends.append(val);
                } else if (activeListKey == QLatin1String("provides")) {
                    d.provides.append(val);
                }
            }
            continue;
        }

        activeListKey.clear();
        const int colon = rawLine.indexOf(QLatin1Char(':'));
        if (colon <= 0) {
            continue;
        }
        const QString key = rawLine.left(colon).trimmed();
        const QString val = rawLine.mid(colon + 1).trimmed();

        if (key == QLatin1String("pkgname")) {
            d.pkgname = val;
            d.valid = true;
        } else if (key == QLatin1String("pkgver")) {
            d.pkgver = val;
            d.valid = true;
        } else if (key == QLatin1String("architecture")) {
            d.architecture = val;
        } else if (key == QLatin1String("short_desc")) {
            d.shortDesc = val;
        } else if (key == QLatin1String("repository")) {
            d.repository = val;
        } else if (key == QLatin1String("installed_size")) {
            d.installedBytes = parseSizeToBytes(val);
            d.installedSize = d.installedBytes >= 0 ? formatByteSize(d.installedBytes) : val;
        } else if (key == QLatin1String("filename-size")) {
            d.downloadBytes = parseSizeToBytes(val);
            d.downloadSize = d.downloadBytes >= 0 ? formatByteSize(d.downloadBytes) : val;
        } else if (key == QLatin1String("license")) {
            d.license = val;
        } else if (key == QLatin1String("homepage")) {
            d.homepage = val;
        } else if (key == QLatin1String("maintainer")) {
            d.maintainer = val;
        } else if (key == QLatin1String("run_depends")) {
            activeListKey = key;
            if (!val.isEmpty()) {
                d.runDepends.append(val);
            }
        } else if (key == QLatin1String("provides")) {
            activeListKey = key;
            if (!val.isEmpty()) {
                d.provides.append(val);
            }
        }
    }

    return d;
}

void XbpsRepoEngine::parseDryRunOutput(const QString &output, XbpsInstallPlan &plan)
{
    plan.items.clear();
    plan.rawLines.clear();
    plan.totalDownloadBytes = 0;
    plan.totalInstalledBytes = 0;

    const QStringList lines = output.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    for (const QString &raw : lines) {
        const QString trimmed = raw.trimmed();
        if (trimmed.isEmpty()) {
            continue;
        }
        plan.rawLines.append(trimmed);

        // Format: "htop-3.5.3_1 install x86_64 https://repo-fastly.voidlinux.org/current 436410 182296"
        const QStringList cols = trimmed.split(QLatin1Char(' '), Qt::SkipEmptyParts);
        if (cols.size() >= 6) {
            bool okInst = false;
            bool okDl = false;
            const qint64 instBytes = cols.at(4).toLongLong(&okInst);
            const qint64 dlBytes = cols.at(5).toLongLong(&okDl);
            if (okInst && okDl) {
                XbpsInstallPreviewItem item;
                item.pkgver = cols.at(0);
                item.action = cols.at(1);
                item.arch = cols.at(2);
                item.repoUrl = cols.at(3);
                item.repoLabel = friendlyRepoLabel(item.repoUrl);
                item.installedBytes = instBytes;
                item.downloadBytes = dlBytes;
                plan.totalInstalledBytes += instBytes;
                plan.totalDownloadBytes += dlBytes;
                plan.items.append(std::move(item));
            }
        }
    }
}

QVector<XbpsRepoInfo> XbpsRepoEngine::listRepositories(QString *errorOut)
{
    const QString xbpsQuery = QStandardPaths::findExecutable(QStringLiteral("xbps-query"));
    if (xbpsQuery.isEmpty()) {
        if (errorOut) {
            *errorOut = QStringLiteral("xbps-query was not found in PATH.");
        }
        return {};
    }

    QProcess proc;
    proc.start(xbpsQuery, {QStringLiteral("-L")});
    if (!proc.waitForFinished(5000)) {
        proc.kill();
        if (errorOut) {
            *errorOut = QStringLiteral("Timed out querying host XBPS repositories.");
        }
        return {};
    }
    if (proc.exitCode() != 0) {
        if (errorOut) {
            const QString err = QString::fromUtf8(proc.readAllStandardError()).trimmed();
            *errorOut = err.isEmpty() ? QStringLiteral("xbps-query -L failed.") : err;
        }
        return {};
    }
    return parseRepoListOutput(QString::fromUtf8(proc.readAllStandardOutput()));
}

QHash<QString, QStringList> XbpsRepoEngine::parseReverseDependencies(const QString &runDependsOutput,
                                                                     const QString &providesOutput)
{
    // Map virtual package names (excluding cmd:/pc:/soname: helpers) to their installed providers.
    QHash<QString, QSet<QString>> virtualProviders;
    if (!providesOutput.isEmpty()) {
        const QStringList lines = providesOutput.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
        for (const QString &raw : lines) {
            const int colon = raw.indexOf(QStringLiteral(": "));
            if (colon <= 0) {
                continue;
            }
            QString providerName;
            splitPkgVer(raw.left(colon).trimmed(), &providerName, nullptr);
            const QString providedSpec = raw.mid(colon + 2).trimmed();
            if (providerName.isEmpty() || providedSpec.isEmpty()
                || providedSpec.contains(QLatin1Char(':'))) {
                continue;
            }
            QString virtualName;
            splitPkgVer(providedSpec, &virtualName, nullptr);
            if (!virtualName.isEmpty() && virtualName != providerName) {
                virtualProviders[virtualName].insert(providerName);
            }
        }
    }

    auto extractDepName = [](const QString &spec) -> QString {
        const QStringView sv = QStringView(spec).trimmed();
        if (sv.isEmpty()) {
            return {};
        }
        for (qsizetype i = 0; i < sv.size(); ++i) {
            const char16_t ch = sv.at(i).unicode();
            if (ch == '<' || ch == '>' || ch == '=' || ch == '!') {
                return sv.left(i).trimmed().toString();
            }
        }
        QString name;
        splitPkgVer(sv.toString(), &name, nullptr);
        return name;
    };

    QHash<QString, QSet<QString>> revSets;
    const QStringList depLines = runDependsOutput.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    for (const QString &raw : depLines) {
        const int colon = raw.indexOf(QStringLiteral(": "));
        if (colon <= 0) {
            continue;
        }
        QString dependentName;
        splitPkgVer(raw.left(colon).trimmed(), &dependentName, nullptr);
        const QString depName = extractDepName(raw.mid(colon + 2));
        if (dependentName.isEmpty() || depName.isEmpty() || depName == dependentName) {
            continue;
        }

        revSets[depName].insert(dependentName);

        // If the dependency is a virtual provided by a single installed package,
        // removing that sole provider also causes a dependency conflict.
        const auto provIt = virtualProviders.constFind(depName);
        if (provIt != virtualProviders.constEnd() && provIt.value().size() == 1) {
            const QString soleProvider = *provIt.value().constBegin();
            if (soleProvider != dependentName) {
                revSets[soleProvider].insert(dependentName);
            }
        }
    }

    QHash<QString, QStringList> result;
    result.reserve(revSets.size());
    for (auto it = revSets.constBegin(); it != revSets.constEnd(); ++it) {
        QStringList list = it.value().values();
        std::sort(list.begin(), list.end(), [](const QString &a, const QString &b) {
            return QString::compare(a, b, Qt::CaseInsensitive) < 0;
        });
        result.insert(it.key(), std::move(list));
    }
    return result;
}

XbpsCatalogSnapshot XbpsRepoEngine::loadCatalog(const std::atomic_bool *cancelFlag)
{
    XbpsCatalogSnapshot snap;
    QString err;
    snap.repos = listRepositories(&err);
    if (!err.isEmpty()) {
        snap.error = err;
        return snap;
    }

    const QString xbpsQuery = QStandardPaths::findExecutable(QStringLiteral("xbps-query"));
    if (xbpsQuery.isEmpty()) {
        snap.error = QStringLiteral("xbps-query was not found in PATH.");
        return snap;
    }

    int totalHint = 0;
    for (const XbpsRepoInfo &repo : snap.repos) {
        totalHint += qMax(0, repo.packageCount);
    }
    snap.packages.reserve(totalHint);

    // Deduplicate only identical (name, repoUrl) pairs while preserving repo attribution.
    for (const XbpsRepoInfo &repo : snap.repos) {
        if (cancelFlag && cancelFlag->load(std::memory_order_relaxed)) {
            return snap;
        }
        QProcess proc;
        proc.start(xbpsQuery,
                   {QStringLiteral("-i"),
                    QStringLiteral("-R"),
                    QStringLiteral("--repository=") + repo.url,
                    QStringLiteral("-s"),
                    QString()});
        if (!proc.waitForFinished(15000)) {
            proc.kill();
            continue;
        }
        if (proc.exitCode() != 0) {
            continue;
        }
        const QString out = QString::fromUtf8(proc.readAllStandardOutput());
        QVector<XbpsPackageEntry> repoPkgs = parseRepoPackagesOutput(out, repo.label, repo.url);
        for (XbpsPackageEntry &e : repoPkgs) {
            snap.packages.append(std::move(e));
        }
    }

    if (cancelFlag && cancelFlag->load(std::memory_order_relaxed)) {
        return snap;
    }

    // Query installed reverse dependencies in two fast batch calls (~40 ms total)
    // so installed packages that would trigger a dependency conflict on removal
    // display their status right in the main XBPS Manager table.
    auto runFastQuery = [&xbpsQuery](const QStringList &args) -> QString {
        QProcess proc;
        proc.start(xbpsQuery, args);
        if (!proc.waitForFinished(10000)) {
            proc.kill();
            proc.waitForFinished(500);
            return {};
        }
        return proc.exitCode() == 0 ? QString::fromUtf8(proc.readAllStandardOutput()) : QString();
    };
    const QString runDepsOut = runFastQuery({QStringLiteral("-p"), QStringLiteral("run_depends"), QStringLiteral("-s"), QString()});
    const QString providesOut = runFastQuery({QStringLiteral("-p"), QStringLiteral("provides"), QStringLiteral("-s"), QString()});
    const QHash<QString, QStringList> reverseDeps = parseReverseDependencies(runDepsOut, providesOut);
    for (XbpsPackageEntry &e : snap.packages) {
        if (e.installed) {
            const auto it = reverseDeps.constFind(e.name);
            if (it != reverseDeps.constEnd()) {
                e.requiredBy = it.value();
            }
        }
    }

    std::sort(snap.packages.begin(), snap.packages.end(), [](const XbpsPackageEntry &a, const XbpsPackageEntry &b) {
        const int cmp = QString::compare(a.name, b.name, Qt::CaseInsensitive);
        if (cmp != 0) {
            return cmp < 0;
        }
        return a.repoLabel < b.repoLabel;
    });

    return snap;
}

XbpsPackageDetails XbpsRepoEngine::queryPackageDetails(const QString &pkgName, const QString &repoUrl)
{
    if (!isValidPkgToken(pkgName)) {
        return {};
    }
    const QString xbpsQuery = QStandardPaths::findExecutable(QStringLiteral("xbps-query"));
    if (xbpsQuery.isEmpty()) {
        return {};
    }

    QStringList args;
    if (!repoUrl.isEmpty()) {
        args << QStringLiteral("-i") << QStringLiteral("-R") << (QStringLiteral("--repository=") + repoUrl);
    } else {
        args << QStringLiteral("-R");
    }
    args << QStringLiteral("-S") << pkgName;

    QProcess proc;
    proc.start(xbpsQuery, args);
    if (!proc.waitForFinished(5000) || proc.exitCode() != 0) {
        return {};
    }
    return parsePackageShowOutput(QString::fromUtf8(proc.readAllStandardOutput()));
}

XbpsInstallPlan XbpsRepoEngine::buildInstallPlan(const QStringList &packages, bool syncFirst)
{
    XbpsInstallPlan plan;
    for (const QString &p : packages) {
        if (isValidPkgToken(p) && !plan.requestedPackages.contains(p)) {
            plan.requestedPackages.append(p);
        }
    }
    if (plan.requestedPackages.isEmpty()) {
        plan.errorText = QStringLiteral("No valid XBPS packages selected.");
        return plan;
    }

    plan.commandDisplay = QStringLiteral("sudo xbps-install %1 %2")
                              .arg(syncFirst ? QStringLiteral("-Sy") : QStringLiteral("-y"),
                                   plan.requestedPackages.join(QLatin1Char(' ')));

    const QString xbpsInstall = QStandardPaths::findExecutable(QStringLiteral("xbps-install"));
    if (xbpsInstall.isEmpty()) {
        plan.errorText = QStringLiteral("xbps-install was not found in PATH.");
        return plan;
    }

    QStringList args = {QStringLiteral("-n")};
    args.append(plan.requestedPackages);

    QProcess proc;
    proc.start(xbpsInstall, args);
    if (!proc.waitForFinished(10000)) {
        proc.kill();
        plan.blockedByError = true;
        plan.errorText = QStringLiteral("Timed out running xbps-install dry-run.");
        return plan;
    }

    const QString out = QString::fromUtf8(proc.readAllStandardOutput()).trimmed();
    const QString err = QString::fromUtf8(proc.readAllStandardError()).trimmed();
    parseDryRunOutput(out, plan);

    if (proc.exitCode() != 0) {
        plan.blockedByError = true;
        plan.errorText = !err.isEmpty() ? err : (!out.isEmpty() ? out : QStringLiteral("xbps-install dry-run failed."));
        return plan;
    }

    plan.allowed = true;
    return plan;
}

void XbpsRepoEngine::parseRemoveDryRunOutput(const QString &output, XbpsRemovePlan &plan)
{
    plan.items.clear();
    plan.rawLines.clear();
    plan.totalFreedBytes = 0;

    const QStringList lines = output.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    for (const QString &raw : lines) {
        const QString trimmed = raw.trimmed();
        if (trimmed.isEmpty()) {
            continue;
        }
        plan.rawLines.append(trimmed);

        const QStringList cols = trimmed.split(QLatin1Char(' '), Qt::SkipEmptyParts);
        if (cols.size() >= 5) {
            bool okInst = false;
            const qint64 instBytes = cols.at(4).toLongLong(&okInst);
            if (okInst) {
                XbpsInstallPreviewItem item;
                item.pkgver = cols.at(0);
                item.action = cols.at(1);
                item.arch = cols.at(2);
                item.repoUrl = cols.at(3);
                item.repoLabel = friendlyRepoLabel(item.repoUrl);
                item.installedBytes = instBytes;
                if (cols.size() >= 6) {
                    item.downloadBytes = cols.at(5).toLongLong();
                }
                plan.totalFreedBytes += instBytes;
                plan.items.append(std::move(item));
            }
        }
    }
}

XbpsRemovePlan XbpsRepoEngine::buildRemovePlan(const QStringList &packages,
                                               bool removeUnusedDeps,
                                               bool allowProtectedSystem)
{
    XbpsRemovePlan plan;
    plan.removeUnusedDeps = removeUnusedDeps;

    for (const QString &p : packages) {
        if (isValidPkgToken(p) && !plan.requestedPackages.contains(p)) {
            plan.requestedPackages.append(p);
        }
    }
    if (plan.requestedPackages.isEmpty()) {
        plan.errorText = QStringLiteral("No valid installed XBPS packages selected.");
        return plan;
    }

    for (const QString &pkg : plan.requestedPackages) {
        DesktopAppInfo probe;
        probe.desktopId = pkg;
        probe.name = pkg;
        probe.xbpsPackage = pkg;
        probe.origin = AppOrigin::Native;
        QString reason;
        if (UninstallEngine::isProtectedFromUninstall(probe, &reason, allowProtectedSystem)) {
            plan.blockedByDeps = true;
            plan.errorText = reason;
            return plan;
        }
    }

    plan.commandDisplay = QStringLiteral("sudo xbps-remove %1 %2")
                              .arg(removeUnusedDeps ? QStringLiteral("-R -y") : QStringLiteral("-y"),
                                   plan.requestedPackages.join(QLatin1Char(' ')));

    const QString xbpsRemove = QStandardPaths::findExecutable(QStringLiteral("xbps-remove"));
    if (xbpsRemove.isEmpty()) {
        plan.errorText = QStringLiteral("xbps-remove was not found in PATH.");
        return plan;
    }

    QStringList args;
    if (removeUnusedDeps) {
        args << QStringLiteral("-R");
    }
    args << QStringLiteral("-n");
    args.append(plan.requestedPackages);

    QProcess proc;
    proc.start(xbpsRemove, args);
    if (!proc.waitForFinished(10000)) {
        proc.kill();
        plan.blockedByDeps = true;
        plan.errorText = QStringLiteral("Timed out running xbps-remove dry-run.");
        return plan;
    }

    const QString out = QString::fromUtf8(proc.readAllStandardOutput()).trimmed();
    const QString err = QString::fromUtf8(proc.readAllStandardError()).trimmed();
    const QString combined = (!out.isEmpty() && !err.isEmpty())
        ? (out + QLatin1Char('\n') + err)
        : (!out.isEmpty() ? out : err);
    parseRemoveDryRunOutput(out, plan);

    if (proc.exitCode() != 0) {
        plan.blockedByDeps = true;
        plan.errorText = !combined.isEmpty() ? combined : QStringLiteral("xbps-remove dry-run failed.");
        return plan;
    }

    if (!allowProtectedSystem) {
        for (const XbpsInstallPreviewItem &it : plan.items) {
            QString pkgName;
            splitPkgVer(it.pkgver, &pkgName, nullptr);
            DesktopAppInfo probe;
            probe.desktopId = pkgName;
            probe.name = pkgName;
            probe.xbpsPackage = pkgName;
            probe.origin = AppOrigin::Native;
            QString reason;
            if (UninstallEngine::isProtectedFromUninstall(probe, &reason, false)) {
                plan.blockedByDeps = true;
                plan.errorText = reason;
                return plan;
            }
        }
    }

    plan.allowed = true;
    return plan;
}

bool XbpsRepoEngine::runSudoCommand(const QString &program,
                                    const QStringList &args,
                                    const QString &sudoPassword,
                                    QString *outputOut,
                                    QString *errorOut,
                                    int timeoutMs)
{
    const QString sudoBin = QStandardPaths::findExecutable(QStringLiteral("sudo"));
    if (sudoBin.isEmpty()) {
        if (errorOut) {
            *errorOut = QStringLiteral("sudo executable was not found in PATH.");
        }
        return false;
    }

    QProcess proc;
    proc.setProcessChannelMode(QProcess::MergedChannels);

    QStringList sudoArgs = {QStringLiteral("-S"), QStringLiteral("-p"), QString(), QStringLiteral("--"), program};
    sudoArgs.append(args);
    proc.start(sudoBin, sudoArgs);

    if (!proc.waitForStarted(5000)) {
        if (errorOut) {
            *errorOut = QStringLiteral("Failed to start sudo.");
        }
        return false;
    }

    QByteArray payload = sudoPassword.toUtf8();
    payload.append('\n');
    proc.write(payload);
    proc.closeWriteChannel();
    payload.fill('\0');

    if (!proc.waitForFinished(timeoutMs)) {
        proc.kill();
        if (errorOut) {
            *errorOut = QStringLiteral("Command timed out: %1").arg(program);
        }
        return false;
    }

    const QString combined = QString::fromUtf8(proc.readAllStandardOutput()).trimmed();
    if (outputOut) {
        *outputOut = combined;
    }
    if (proc.exitCode() != 0) {
        if (errorOut) {
            *errorOut = combined.isEmpty()
                ? QStringLiteral("%1 exited with code %2.").arg(program).arg(proc.exitCode())
                : combined;
        }
        return false;
    }
    return true;
}

XbpsActionResult XbpsRepoEngine::syncRepositories(const QString &sudoPassword)
{
    XbpsActionResult res;
    const QString xbpsInstall = QStandardPaths::findExecutable(QStringLiteral("xbps-install"));
    if (xbpsInstall.isEmpty()) {
        res.error = QStringLiteral("xbps-install was not found in PATH.");
        return res;
    }

    res.logLines.append(QStringLiteral("  Running: sudo xbps-install -S"));
    QString out;
    QString err;
    if (!runSudoCommand(xbpsInstall, {QStringLiteral("-S")}, sudoPassword, &out, &err, 120000)) {
        res.error = err;
        for (const QString &line : out.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
            res.logLines.append(QStringLiteral("    ") + line);
        }
        return res;
    }

    for (const QString &line : out.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
        res.logLines.append(QStringLiteral("    ") + line);
    }
    res.success = true;
    res.summary = QStringLiteral("XBPS repositories synchronized");
    return res;
}

XbpsActionResult XbpsRepoEngine::installPackages(const QStringList &packages,
                                                 bool syncFirst,
                                                 const QString &sudoPassword,
                                                 bool triggerRefreshApps,
                                                 bool verifySecurityBeforeInstall)
{
    XbpsActionResult res;
    QStringList validPkgs;
    for (const QString &p : packages) {
        if (isValidPkgToken(p) && !validPkgs.contains(p)) {
            validPkgs.append(p);
        }
    }
    if (validPkgs.isEmpty()) {
        res.error = QStringLiteral("No valid packages selected to install.");
        return res;
    }

    const QString xbpsInstall = QStandardPaths::findExecutable(QStringLiteral("xbps-install"));
    if (xbpsInstall.isEmpty()) {
        res.error = QStringLiteral("xbps-install was not found in PATH.");
        return res;
    }

    QStringList plannedPkgs = validPkgs;
    const QSet<QString> desktopBefore = snapshotSystemDesktopEntries();

    if (verifySecurityBeforeInstall) {
        // Phase 1: Download packages only (`xbps-install -D`) and verify RSA signatures / SHA-256
        // checksums BEFORE unpacking any files or running any package install scripts.
        QStringList downloadArgs;
        downloadArgs << (syncFirst ? QStringLiteral("-SDy") : QStringLiteral("-Dy"));
        downloadArgs.append(validPkgs);

        res.logLines.append(
            QStringLiteral("  [Phase 1/3] Downloading & verifying package signatures: sudo xbps-install %1")
                .arg(downloadArgs.join(QLatin1Char(' '))));

        QString dlOut;
        QString dlErr;
        if (!runSudoCommand(xbpsInstall, downloadArgs, sudoPassword, &dlOut, &dlErr, 600000)) {
            res.error = dlErr;
            for (const QString &line : dlOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
                res.logLines.append(QStringLiteral("    ") + line);
            }
            return res;
        }
        for (const QString &line : dlOut.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
            res.logLines.append(QStringLiteral("    ") + line);
        }

        // Phase 2: Inspect every downloaded .xbps archive (explicit packages + pulled-in dependencies)
        // for malicious install/remove scripts, destructive commands, OS backdoors, or unsafe payloads.
        const XbpsInstallPlan postDownloadPlan = buildInstallPlan(validPkgs, false);
        for (const XbpsInstallPreviewItem &it : postDownloadPlan.items) {
            QString pkgName;
            splitPkgVer(it.pkgver, &pkgName, nullptr);
            if (!pkgName.isEmpty() && !plannedPkgs.contains(pkgName)) {
                plannedPkgs.append(pkgName);
            }
        }

        res.logLines.append(QStringLiteral("  [Phase 2/3] Running pre-install security audit on downloaded .xbps archives…"));
        const QVector<XbpsRepoInfo> hostRepos = listRepositories();
        const XbpsSecurityReport secReport = XbpsSecurityVerifier::verifyInstallTransaction(postDownloadPlan, hostRepos);
        res.securityAuditRan = true;
        res.securityReport = secReport;
        res.logLines.append(secReport.logLines);

        if (!secReport.passed) {
            res.blockedBySecurity = true;
            res.error = QStringLiteral(
                            "Installation blocked by pre-install security check: %1 critical threat(s) detected across %2 package(s). Zero packages were installed.")
                            .arg(secReport.criticalCount())
                            .arg(secReport.packagesScanned);
            return res;
        }

        // Phase 3: Install from verified local cache (`xbps-install -y`).
        QStringList installArgs;
        installArgs << QStringLiteral("-y");
        installArgs.append(validPkgs);

        res.logLines.append(
            QStringLiteral("  [Phase 3/3] Installing verified packages: sudo xbps-install %1")
                .arg(installArgs.join(QLatin1Char(' '))));

        QString out;
        QString err;
        if (!runSudoCommand(xbpsInstall, installArgs, sudoPassword, &out, &err, 600000)) {
            res.error = err;
            for (const QString &line : out.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
                res.logLines.append(QStringLiteral("    ") + line);
            }
            return res;
        }
        for (const QString &line : out.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
            res.logLines.append(QStringLiteral("    ") + line);
        }
    } else {
        const XbpsInstallPlan prePlan = buildInstallPlan(validPkgs, false);
        for (const XbpsInstallPreviewItem &it : prePlan.items) {
            QString pkgName;
            splitPkgVer(it.pkgver, &pkgName, nullptr);
            if (!pkgName.isEmpty() && !plannedPkgs.contains(pkgName)) {
                plannedPkgs.append(pkgName);
            }
        }

        QStringList installArgs;
        installArgs << (syncFirst ? QStringLiteral("-Sy") : QStringLiteral("-y"));
        installArgs.append(validPkgs);

        res.logLines.append(QStringLiteral("  Pre-install security audit is disabled in Settings."));
        res.logLines.append(QStringLiteral("  Running: sudo xbps-install %1").arg(installArgs.join(QLatin1Char(' '))));

        QString out;
        QString err;
        if (!runSudoCommand(xbpsInstall, installArgs, sudoPassword, &out, &err, 600000)) {
            res.error = err;
            for (const QString &line : out.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
                res.logLines.append(QStringLiteral("    ") + line);
            }
            return res;
        }
        for (const QString &line : out.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
            res.logLines.append(QStringLiteral("    ") + line);
        }
    }

    const QSet<QString> desktopAfter = snapshotSystemDesktopEntries();
    QStringList detectedDesktopFiles = findDesktopEntriesInPackages(plannedPkgs);
    for (const QString &entryPath : desktopAfter) {
        if (!desktopBefore.contains(entryPath) && !detectedDesktopFiles.contains(entryPath)) {
            detectedDesktopFiles.append(entryPath);
        }
    }

    res.detectedDesktopFiles = detectedDesktopFiles;
    res.desktopRefreshRecommended = !detectedDesktopFiles.isEmpty();

    if (!detectedDesktopFiles.isEmpty()) {
        if (triggerRefreshApps) {
            res.logLines.append(
                QStringLiteral("  Detected %1 new/updated desktop entry file(s) — running built-in KDE refresh…")
                    .arg(detectedDesktopFiles.size()));
            const KdeRefreshEngine::RefreshResult refresh = KdeRefreshEngine::refreshKdeDesktop();
            res.refreshedDesktopApps = refresh.executed;
            res.logLines.append(refresh.logLines);
        } else {
            res.logLines.append(
                QStringLiteral("  Detected %1 new/updated desktop entry file(s) — KDE desktop refresh recommended.")
                    .arg(detectedDesktopFiles.size()));
        }
    }

    res.success = true;
    res.summary = validPkgs.size() == 1
        ? QStringLiteral("Installed %1 successfully").arg(validPkgs.first())
        : QStringLiteral("Installed %1 packages successfully").arg(validPkgs.size());
    return res;
}

XbpsActionResult XbpsRepoEngine::removePackages(const QStringList &packages,
                                                const XbpsRemoveOptions &options,
                                                const QString &sudoPassword,
                                                const QString &homeDir)
{
    XbpsActionResult res;
    const XbpsRemovePlan plan = buildRemovePlan(packages, options.removeUnusedDeps, options.allowProtectedSystem);
    if (!plan.allowed) {
        res.error = plan.errorText.isEmpty() ? QStringLiteral("Removal is not allowed.") : plan.errorText;
        return res;
    }

    QStringList allRemovedPkgs;
    for (const XbpsInstallPreviewItem &it : plan.items) {
        QString pkgName;
        splitPkgVer(it.pkgver, &pkgName, nullptr);
        if (!pkgName.isEmpty() && !allRemovedPkgs.contains(pkgName)) {
            allRemovedPkgs.append(pkgName);
        }
    }
    for (const QString &p : plan.requestedPackages) {
        if (!allRemovedPkgs.contains(p)) {
            allRemovedPkgs.append(p);
        }
    }

    bool hadAnyDesktopFile = false;
    QStringList removedDesktopFiles;
    QSet<QString> removedTokenSet;
    QStringList candidateSystemDirs;
    QSet<QString> seenSysDirs;

    for (const QString &pkg : allRemovedPkgs) {
        PreRemovePackageSnapshot snap = inspectPackageFilesBeforeRemoval(pkg);
        if (snap.hasDesktopFile) {
            hadAnyDesktopFile = true;
            for (const QString &df : snap.desktopFiles) {
                if (!removedDesktopFiles.contains(df)) {
                    removedDesktopFiles.append(df);
                }
            }
        }
        removedTokenSet.insert(pkg.toLower());
        for (const QString &b : snap.binaries) {
            removedTokenSet.insert(b.toLower());
        }
        for (const QString &id : snap.desktopIds) {
            removedTokenSet.insert(id.toLower());
            const QString lastSeg = id.section(QLatin1Char('.'), -1).toLower();
            if (!lastSeg.isEmpty()) {
                removedTokenSet.insert(lastSeg);
            }
        }
        for (const QString &d : snap.candidateSystemDirs) {
            if (!seenSysDirs.contains(d)) {
                seenSysDirs.insert(d);
                candidateSystemDirs.append(d);
            }
        }
    }

    const QString xbpsRemove = QStandardPaths::findExecutable(QStringLiteral("xbps-remove"));
    if (xbpsRemove.isEmpty()) {
        res.error = QStringLiteral("xbps-remove was not found in PATH.");
        return res;
    }

    QStringList removeArgs;
    if (options.removeUnusedDeps) {
        removeArgs << QStringLiteral("-R");
    }
    removeArgs << QStringLiteral("-y");
    removeArgs.append(plan.requestedPackages);

    res.logLines.append(QStringLiteral("  Running: sudo xbps-remove %1").arg(removeArgs.join(QLatin1Char(' '))));
    QString out;
    QString err;
    if (!runSudoCommand(xbpsRemove, removeArgs, sudoPassword, &out, &err, 600000)) {
        res.error = err;
        for (const QString &line : out.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
            res.logLines.append(QStringLiteral("    ") + line);
        }
        return res;
    }
    for (const QString &line : out.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
        res.logLines.append(QStringLiteral("    ") + line);
    }

    const QString effectiveHome = QDir::cleanPath(homeDir.isEmpty() ? QDir::homePath() : homeDir);
    int removedUserPaths = 0;
    int removedEmptyDirs = 0;

    if (options.removeUserConfigs) {
        const QVector<DesktopAppInfo> remainingApps = DesktopAppScanner::scan();
        const AppPathResolver resolver(effectiveHome);
        const OrphanScanner orphanScanner(effectiveHome);
        const QVector<OrphanItem> liveOrphans = orphanScanner.scan(remainingApps, resolver);

        QVector<AppDataPath> verifiedToRemove;
        QSet<QString> seenPaths;
        QStringList userParentDirsToCheck;

        for (const OrphanItem &o : liveOrphans) {
            if (o.isBrowserIntegrationStub || o.isFlatpak) {
                continue;
            }
            const QString hintLow = o.appHint.toLower();
            const QString baseLow = QFileInfo(o.path).fileName().toLower();
            bool matchesRemoved = removedTokenSet.contains(hintLow) || removedTokenSet.contains(baseLow);
            if (!matchesRemoved) {
                for (const QString &tok : removedTokenSet) {
                    if (tok.size() >= 3
                        && (baseLow == tok + QStringLiteral("rc")
                            || baseLow == tok + QStringLiteral("staterc")
                            || baseLow == tok + QStringLiteral(".conf")
                            || baseLow == tok + QStringLiteral(".cfg")
                            || baseLow == tok + QStringLiteral(".ini")
                            || baseLow == tok + QStringLiteral(".json")
                            || baseLow == tok + QStringLiteral(".toml")
                            || baseLow == QStringLiteral(".") + tok
                            || baseLow == QStringLiteral(".") + tok + QStringLiteral("rc"))) {
                        matchesRemoved = true;
                        break;
                    }
                }
            }
            if (!matchesRemoved) {
                continue;
            }

            const QString cleaned = QDir::cleanPath(o.path);
            if (!seenPaths.contains(cleaned)) {
                seenPaths.insert(cleaned);
                AppDataPath p;
                p.path = cleaned;
                p.category = o.category;
                p.isDirectory = o.isDirectory;
                p.note = o.reason;
                verifiedToRemove.append(p);
                userParentDirsToCheck.append(QFileInfo(cleaned).path());
            }
        }

        if (!verifiedToRemove.isEmpty()) {
            DesktopAppInfo pseudoApp;
            pseudoApp.desktopId = plan.requestedPackages.first();
            pseudoApp.name = plan.requestedPackages.join(QStringLiteral(", "));

            ResetEngine resetEngine(effectiveHome);
            ResetEngine::Options resetOpts;
            resetOpts.moveToTrash = options.moveUserConfigsToTrash;
            resetOpts.createBackup = options.createBackupBeforeConfigDelete;
            resetOpts.allowProtectedSystemFiles = options.allowProtectedSystem;

            const ResetReport traceReport = resetEngine.execute(pseudoApp, verifiedToRemove, resetOpts);
            if (traceReport.backupCreated) {
                res.logLines.append(QStringLiteral("  Backup saved: %1").arg(traceReport.backupPath));
            }
            removedUserPaths = traceReport.succeededCount;
            for (const ResetItemResult &ir : traceReport.items) {
                res.logLines.append(
                    ir.success
                        ? QStringLiteral("    [OK] %1 unused user config/data: %2")
                              .arg(ir.movedToTrash ? QStringLiteral("Trashed") : QStringLiteral("Removed"), ir.path)
                        : QStringLiteral("    [WARN] Could not remove %1: %2").arg(ir.path, ir.error));
            }

            if (options.cleanEmptyDirs) {
                std::sort(userParentDirsToCheck.begin(), userParentDirsToCheck.end(),
                          [](const QString &a, const QString &b) { return a.size() > b.size(); });
                QSet<QString> checkedParents;
                for (const QString &rawDir : userParentDirsToCheck) {
                    QString dir = QDir::cleanPath(rawDir);
                    while (!dir.isEmpty()
                           && dir.startsWith(effectiveHome + QLatin1Char('/'))
                           && !isUserXdgRoot(dir, effectiveHome)
                           && !checkedParents.contains(dir)) {
                        checkedParents.insert(dir);
                        if (!isDirectoryStrictlyEmpty(dir)) {
                            break;
                        }
                        if (QDir().rmdir(dir)) {
                            ++removedEmptyDirs;
                            res.logLines.append(QStringLiteral("    [OK] Removed empty user folder: %1").arg(dir));
                            dir = QFileInfo(dir).path();
                        } else {
                            break;
                        }
                    }
                }
            }
        }
    }

    if (options.cleanEmptyDirs && !candidateSystemDirs.isEmpty()) {
        std::sort(candidateSystemDirs.begin(), candidateSystemDirs.end(),
                  [](const QString &a, const QString &b) { return a.size() > b.size(); });

        QStringList verifiedEmptySysDirs;
        for (const QString &dir : candidateSystemDirs) {
            if (!isSafeEmptySystemDir(dir)) {
                continue;
            }
            if (!isDirectoryStrictlyEmpty(dir)) {
                continue;
            }
            if (isDirectoryOwnedByAnyXbpsPkg(dir)) {
                continue;
            }
            verifiedEmptySysDirs.append(dir);
        }

        if (!verifiedEmptySysDirs.isEmpty()) {
            const QString rmdirBin = QStandardPaths::findExecutable(QStringLiteral("rmdir"));
            const QString rmdirProg = rmdirBin.isEmpty() ? QStringLiteral("/bin/rmdir") : rmdirBin;
            for (const QString &dir : verifiedEmptySysDirs) {
                QString rmOut;
                QString rmErr;
                if (runSudoCommand(rmdirProg, {QStringLiteral("--"), dir}, sudoPassword, &rmOut, &rmErr, 10000)) {
                    ++removedEmptyDirs;
                    res.logLines.append(QStringLiteral("    [OK] Removed empty unowned directory: %1").arg(dir));
                }
            }
        }
    }

    res.detectedDesktopFiles = removedDesktopFiles;
    res.desktopRefreshRecommended = hadAnyDesktopFile;

    if (hadAnyDesktopFile) {
        if (options.triggerRefreshApps) {
            res.logLines.append(
                QStringLiteral("  Removed package(s) contained desktop entry file(s) — running built-in KDE refresh…"));
            const KdeRefreshEngine::RefreshResult refresh = KdeRefreshEngine::refreshKdeDesktop(effectiveHome);
            res.refreshedDesktopApps = refresh.executed;
            res.logLines.append(refresh.logLines);
        } else {
            res.logLines.append(
                QStringLiteral("  Removed package(s) contained %1 desktop entry file(s) — KDE desktop refresh recommended.")
                    .arg(removedDesktopFiles.size()));
        }
    }

    res.success = true;
    const int totalRemoved = qMax(plan.requestedPackages.size(), allRemovedPkgs.size());
    res.summary = totalRemoved == 1
        ? QStringLiteral("Removed %1 successfully").arg(plan.requestedPackages.first())
        : QStringLiteral("Removed %1 XBPS packages successfully").arg(totalRemoved);
    if (removedUserPaths > 0 || removedEmptyDirs > 0) {
        QStringList extras;
        if (removedUserPaths > 0) {
            extras.append(QStringLiteral("%1 unused user configs/data").arg(removedUserPaths));
        }
        if (removedEmptyDirs > 0) {
            extras.append(QStringLiteral("%1 empty folders").arg(removedEmptyDirs));
        }
        res.summary += QStringLiteral(" (%1 cleaned)").arg(extras.join(QStringLiteral(", ")));
    }
    return res;
}
