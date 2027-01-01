#pragma once

#include <QString>
#include <QStringList>
#include <QVector>
#include <QtGlobal>

#include <functional>

struct XbpsInstallPlan;
struct XbpsRepoInfo;

enum class XbpsSecuritySeverity {
    Warning,
    Critical,
};

struct XbpsSecurityFinding {
    XbpsSecuritySeverity severity = XbpsSecuritySeverity::Critical;
    QString pkgver;
    QString sourceFile; // e.g. "./INSTALL", "./REMOVE", "archive", "repository"
    int lineNumber = 0; // 1-indexed line number for script findings
    QString ruleId;
    QString title;
    QString detail;
};

struct XbpsSecurityReport {
    bool passed = true; // True when criticalCount() == 0
    int packagesScanned = 0;
    int scriptsInspected = 0;
    int archivesMissing = 0;
    QVector<XbpsSecurityFinding> findings;
    QStringList logLines;

    int criticalCount() const;
    int warningCount() const;
};

class XbpsSecurityVerifier
{
public:
    // Audits a shell script (./INSTALL, ./REMOVE, runit/cron/trigger scripts) for destructive commands,
    // OS backdoors, privilege-escalation tampering, reverse shells, and obfuscated RCE payloads.
    static QVector<XbpsSecurityFinding> auditScript(const QString &pkgver,
                                                    const QString &scriptPath,
                                                    const QString &scriptContent);

    // Audits a single tar archive entry path and POSIX mode for path traversal, sensitive auth file
    // tampering, world-writable system files, and unexpected SUID/SGID binaries.
    static QVector<XbpsSecurityFinding> auditArchiveEntry(const QString &pkgver,
                                                          const QString &pkgName,
                                                          const QString &entryPath,
                                                          quint32 mode,
                                                          char typeFlag);

    // Decompresses a .xbps (zstd-compressed tar) archive natively via libzstd and audits all
    // headers, permissions, install/remove scripts, and system hooks without extracting to disk.
    static XbpsSecurityReport auditArchiveFile(const QString &archivePath,
                                               const QString &pkgver,
                                               const QString &repoUrl = QString(),
                                               bool repoRsaSigned = true,
                                               bool requireSig2 = false);

    // Verifies every package in a downloaded XBPS install plan before `xbps-install` unpacks/runs scripts.
    static XbpsSecurityReport verifyInstallTransaction(
        const XbpsInstallPlan &plan,
        const QVector<XbpsRepoInfo> &repos,
        const QString &cacheDir = QStringLiteral("/var/cache/xbps"),
        const std::function<void(int current, int total, const QString &pkgver)> &onProgress = {});
};
