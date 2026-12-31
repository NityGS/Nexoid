#pragma once

#include <QProcessEnvironment>
#include <QString>
#include <QStringList>

class KdeRefreshEngine
{
public:
    struct RefreshResult {
        bool executed = false;
        bool kdedRelaunched = false;
        bool plasmaRelaunched = false;
        QStringList logLines;
    };

    // Returns true if an active Wayland or X11 display session is present.
    static bool canRefreshInCurrentSession();

    // Built-in native KDE Plasma 6 refresh (replaces external `refresh-apps` Fish script):
    // clears icon caches, updates user desktop DB, rebuilds ksycoca6 --noincremental,
    // gracefully quits kded6 + plasmashell, and relaunches both detached with a scrubbed environment.
    static RefreshResult refreshKdeDesktop(const QString &homeDir = QString());

    // Exposed for unit testing: removes non-interactive/terminal/agent env vars before relaunching Plasma.
    static QProcessEnvironment buildCleanPlasmaEnvironment(const QProcessEnvironment &base);
};
