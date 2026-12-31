#pragma once

#include "appinfo.h"

#include <QHash>
#include <QString>
#include <QStringList>
#include <QVector>

class DesktopAppScanner
{
public:
    struct SearchDir {
        QString path;
        AppOrigin defaultOrigin = AppOrigin::Native;
    };

    static QVector<SearchDir> defaultSearchDirs(const QString &homeDir = QString());

    static QVector<DesktopAppInfo> scan(const QVector<SearchDir> &dirs = {},
                                        bool probeXbpsOwnership = true,
                                        bool includeDangerousSystem = false,
                                        const QHash<QString, QString> *preloadedDesktopOwners = nullptr,
                                        const QHash<QString, QString> *preloadedInstalledPkgs = nullptr);

    static QHash<QString, QString> queryXbpsDesktopOwners();
    static QHash<QString, QString> queryInstalledXbpsPackages();

    // Exposed for unit testing.
    static bool parseDesktopFile(const QString &filePath,
                                 AppOrigin defaultOrigin,
                                 DesktopAppInfo *out,
                                 bool *isHiddenOrNoDisplay = nullptr,
                                 bool allowNoDisplay = false);
    static QHash<QString, QString> parseXbpsOwnerOutput(const QString &output);
    static bool desktopAllowedInEnvironment(const QString &onlyShowIn,
                                            const QString &notShowIn,
                                            const QString &xdgCurrentDesktop = QString());

    struct ExecSummary {
        QString binaryName;
        QString binaryPath;
        QString flatpakId;
        bool isFlatpak = false;
    };

    static ExecSummary unwrapExec(const QString &execLine, const QString &tryExec = QString());
    static QStringList splitShellTokens(const QString &command);
    static QString stripXbpsVersion(const QString &pkgVer);
};
