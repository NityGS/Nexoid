#pragma once

#include "xbpssecurityverifier.h"

#include <QHash>
#include <QString>
#include <QStringList>
#include <QVector>

#include <atomic>

struct XbpsRepoInfo {
    QString url;        // Full repository URL or local path reported by `xbps-query -L`
    QString label;      // Friendly short label (e.g. "current", "nonfree", "multilib", "multilib/nonfree")
    int packageCount = 0;
    bool rsaSigned = false;
    bool staged = false;
};

struct XbpsPackageEntry {
    QString name;       // Package name without version (e.g. "fastfetch")
    QString version;    // Version suffix (e.g. "2.72.0_1")
    QString pkgver;     // Full pkgver (e.g. "fastfetch-2.72.0_1")
    QString shortDesc;  // Short description
    QString repoLabel;  // Friendly host repo label
    QString repoUrl;    // Exact host repo URL
    bool installed = false;
    bool isDevOrLib = false;
    QStringList requiredBy; // Installed packages that depend on this package (removal causes dependency conflict)
};

struct XbpsPackageDetails {
    bool valid = false;
    QString pkgname;
    QString pkgver;
    QString architecture;
    QString shortDesc;
    QString repository;
    QString installedSize;
    QString downloadSize;
    qint64 installedBytes = -1;
    qint64 downloadBytes = -1;
    QString license;
    QString homepage;
    QString maintainer;
    QStringList runDepends;
    QStringList provides;
};

struct XbpsInstallPreviewItem {
    QString pkgver;
    QString action;      // "install", "update", "reinstall", etc.
    QString arch;
    QString repoUrl;
    QString repoLabel;
    qint64 installedBytes = 0;
    qint64 downloadBytes = 0;
};

struct XbpsInstallPlan {
    bool allowed = false;
    bool blockedByError = false;
    QString errorText;
    QStringList requestedPackages;
    QString commandDisplay;
    QVector<XbpsInstallPreviewItem> items;
    QStringList rawLines;
    qint64 totalDownloadBytes = 0;
    qint64 totalInstalledBytes = 0;
};

struct XbpsRemovePlan {
    bool allowed = false;
    bool blockedByDeps = false;
    QString errorText;
    QStringList requestedPackages;
    bool removeUnusedDeps = true;
    QString commandDisplay;
    QVector<XbpsInstallPreviewItem> items;
    QStringList rawLines;
    qint64 totalFreedBytes = 0;
};

struct XbpsRemoveOptions {
    bool removeUnusedDeps = true;
    bool removeUserConfigs = true;
    bool cleanEmptyDirs = true;
    bool createBackupBeforeConfigDelete = false;
    bool moveUserConfigsToTrash = true;
    bool allowProtectedSystem = false;
    bool triggerRefreshApps = false;
};

struct XbpsActionResult {
    bool success = false;
    bool blockedBySecurity = false;
    bool securityAuditRan = false;
    QString summary;
    QString error;
    QStringList logLines;
    bool refreshedDesktopApps = false;
    bool desktopRefreshRecommended = false;
    QStringList detectedDesktopFiles;
    XbpsSecurityReport securityReport;
};

struct XbpsCatalogSnapshot {
    QVector<XbpsRepoInfo> repos;
    QVector<XbpsPackageEntry> packages;
    QString error;
};

class XbpsRepoEngine
{
public:
    static QVector<XbpsRepoInfo> listRepositories(QString *errorOut = nullptr);

    static XbpsCatalogSnapshot loadCatalog(const std::atomic_bool *cancelFlag = nullptr);

    static XbpsPackageDetails queryPackageDetails(const QString &pkgName,
                                                  const QString &repoUrl = QString());

    static XbpsInstallPlan buildInstallPlan(const QStringList &packages,
                                            bool syncFirst = false);

    static XbpsActionResult syncRepositories(const QString &sudoPassword);

    static XbpsActionResult installPackages(const QStringList &packages,
                                            bool syncFirst,
                                            const QString &sudoPassword,
                                            bool triggerRefreshApps = false,
                                            bool verifySecurityBeforeInstall = true);

    static XbpsRemovePlan buildRemovePlan(const QStringList &packages,
                                          bool removeUnusedDeps = true,
                                          bool allowProtectedSystem = false);

    static XbpsActionResult removePackages(const QStringList &packages,
                                           const XbpsRemoveOptions &options,
                                           const QString &sudoPassword,
                                           const QString &homeDir = QString());

    // Pure parsing & safety helpers exposed for unit tests.
    static qint64 parseSizeToBytes(const QString &text);
    static QString formatByteSize(qint64 bytes);
    static QString friendlyRepoLabel(const QString &repoUrl);
    static bool isDevOrLibPackage(const QString &pkgName);
    static bool isSafeEmptySystemDir(const QString &dirPath);
    static void splitPkgVer(const QString &pkgver, QString *nameOut, QString *versionOut);
    static QVector<XbpsRepoInfo> parseRepoListOutput(const QString &output);
    static QVector<XbpsPackageEntry> parseRepoPackagesOutput(const QString &output,
                                                             const QString &repoLabel,
                                                             const QString &repoUrl);
    static XbpsPackageDetails parsePackageShowOutput(const QString &output);
    static void parseDryRunOutput(const QString &output, XbpsInstallPlan &plan);
    static void parseRemoveDryRunOutput(const QString &output, XbpsRemovePlan &plan);
    static QHash<QString, QStringList> parseReverseDependencies(const QString &runDependsOutput,
                                                                const QString &providesOutput = QString());

private:
    static bool runSudoCommand(const QString &program,
                               const QStringList &args,
                               const QString &sudoPassword,
                               QString *outputOut,
                               QString *errorOut,
                               int timeoutMs = 600000);
};
