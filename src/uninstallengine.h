#pragma once

#include "appinfo.h"

#include <QString>
#include <QStringList>
#include <QVector>

class UninstallEngine
{
public:
    struct UninstallPlan {
        bool allowed = false;
        QString blockReason;
        bool requiresSudo = false;
        QString commandDisplay;
        QStringList xbpsPreviewLines;
        bool xbpsBlockedByDeps = false;
        QStringList rootPathsToRemove;
        QStringList userPathsToRemove;
        QVector<AppDataPath> userDataPaths;
    };

    struct UninstallResult {
        bool success = false;
        QString summary;
        QStringList logLines;
        QString error;
        int tracesRemoved = 0;
        int tracesFailed = 0;
        qint64 tracesFreedBytes = 0;
        bool desktopRefreshRecommended = false;
        QStringList detectedDesktopFiles;
    };

    explicit UninstallEngine(const QString &homeDir = QString(),
                             const QString &appImageRootDir = QString());

    static bool isProtectedFromUninstall(const DesktopAppInfo &app,
                                         QString *reasonOut = nullptr,
                                         bool allowProtectedSystem = false);
    static bool isProtectedPackageName(const QString &pkgName,
                                       bool allowProtectedSystem = false);

    UninstallPlan buildPlan(const DesktopAppInfo &app,
                            bool runLiveXbpsDryRun = true,
                            bool allowProtectedSystem = false) const;

    static bool verifySudoPassword(const QString &password, QString *errorOut = nullptr);

    UninstallResult execute(const DesktopAppInfo &app,
                            const UninstallPlan &plan,
                            bool removeUserTraces,
                            bool createBackupBeforeTraceRemoval,
                            const QString &sudoPassword,
                            bool triggerRefreshApps = false) const;

    // Exposed for unit testing.
    bool isAllowedLocalRootPath(const QString &path) const;
    bool isAllowedAppImageRootPath(const QString &path) const;

private:
    void collectLocalArtifacts(const DesktopAppInfo &app, UninstallPlan &plan) const;
    static bool runProcessWithOptionalSudo(const QString &program,
                                           const QStringList &args,
                                           bool useSudo,
                                           const QString &sudoPassword,
                                           QString *outputOut,
                                           QString *errorOut,
                                           int timeoutMs = 120000);

    QString m_homeDir;
    QString m_appImageRootDir;
};
