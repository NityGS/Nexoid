#include "mainwindow.h"
#include "singleinstance.h"
#include "uisound.h"

#include <QApplication>
#include <QByteArray>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QIcon>
#include <QImage>
#include <QPalette>
#include <QPixmap>
#include <QStandardPaths>
#include <QString>
#include <QStringList>
#include <QStyleFactory>
#include <QStyleHints>
#include <QTextStream>
#include <QTimer>
#include <QWindow>
#include <QtLogging>

#include <KAboutData>
#include <KAboutLicense>
#include <KConfigGroup>
#include <KSharedConfig>

#include <cstdio>

namespace
{
QtMessageHandler g_prevMessageHandler = nullptr;

void filteredMessageHandler(QtMsgType type, const QMessageLogContext &ctx, const QString &msg)
{
    // Void Linux's adwaita-icon-theme declares Inherits=AdwaitaLegacy even when the optional
    // adwaita-icon-theme-legacy package is not installed on XFCE/non-KDE systems.
    if (type == QtWarningMsg
        && ctx.category
        && qstrcmp(ctx.category, "kf.iconthemes") == 0
        && msg.contains(QStringLiteral("AdwaitaLegacy"))) {
        return;
    }
    if (g_prevMessageHandler) {
        g_prevMessageHandler(type, ctx, msg);
    } else {
        fprintf(stderr, "%s\n", msg.toLocal8Bit().constData());
    }
}

// Build a dedicated multi-resolution window/taskbar icon (sent via xdg-toplevel-icon-v1
// in premultiplied ARGB32 so KWin Wayland renders crisp edges with no alpha halo).
QIcon buildWindowIcon(const QIcon &fallbackIcon)
{
    QIcon windowIcon;
    for (int size : {16, 20, 22, 24, 32, 48, 64, 128}) {
        QImage img(QStringLiteral(":/appicon/%1.png").arg(size));
        if (!img.isNull()) {
            windowIcon.addPixmap(
                QPixmap::fromImage(img.convertToFormat(QImage::Format_ARGB32_Premultiplied)));
        }
    }
    return windowIcon.isNull() ? fallbackIcon : windowIcon;
}

bool looksLikeDarkThemeName(const QString &name)
{
    const QString low = name.toLower();
    return low.contains(QStringLiteral("dark"))
        || low.contains(QStringLiteral("noir"))
        || low.contains(QStringLiteral("black"))
        || low.contains(QStringLiteral("dracula"))
        || low.contains(QStringLiteral("mocha"))
        || low.contains(QStringLiteral("macchiato"))
        || low.contains(QStringLiteral("frappe"))
        || low.contains(QStringLiteral("nordic"))
        || low.contains(QStringLiteral("night"));
}

// Detect desktop dark-mode preference on non-KDE desktops (XFCE, GNOME, Sway, etc.).
bool detectNonKdeDarkMode(const QApplication &app)
{
    if (const QStyleHints *hints = QGuiApplication::styleHints()) {
        if (hints->colorScheme() == Qt::ColorScheme::Dark) {
            return true;
        }
        if (hints->colorScheme() == Qt::ColorScheme::Light) {
            return false;
        }
    }

    const QString gtkThemeEnv = qEnvironmentVariable("GTK_THEME");
    if (!gtkThemeEnv.isEmpty() && looksLikeDarkThemeName(gtkThemeEnv)) {
        return true;
    }

    // Check XFCE xfconf xsettings.xml (Net/ThemeName)
    QFile xfceFile(QDir::homePath()
                   + QStringLiteral("/.config/xfce4/xfconf/xfce-perchannel-xml/xsettings.xml"));
    if (xfceFile.open(QIODevice::ReadOnly | QIODevice::Text)) {
        const QString xml = QString::fromUtf8(xfceFile.readAll());
        const int idx = xml.indexOf(QStringLiteral("name=\"ThemeName\""));
        if (idx >= 0) {
            const int end = xml.indexOf(QLatin1Char('>'), idx);
            if (end > idx && looksLikeDarkThemeName(xml.mid(idx, end - idx))) {
                return true;
            }
        }
    }

    // Check GTK 3 settings.ini
    QFile gtkFile(QDir::homePath() + QStringLiteral("/.config/gtk-3.0/settings.ini"));
    if (gtkFile.open(QIODevice::ReadOnly | QIODevice::Text)) {
        QTextStream ts(&gtkFile);
        while (!ts.atEnd()) {
            const QString line = ts.readLine().trimmed();
            if (line.startsWith(QStringLiteral("gtk-application-prefer-dark-theme"), Qt::CaseInsensitive)) {
                const QString val = line.section(QLatin1Char('='), 1).trimmed().toLower();
                if (val == QLatin1String("1") || val == QLatin1String("true")) {
                    return true;
                }
            } else if (line.startsWith(QStringLiteral("gtk-theme-name"), Qt::CaseInsensitive)) {
                const QString val = line.section(QLatin1Char('='), 1).trimmed();
                if (looksLikeDarkThemeName(val)) {
                    return true;
                }
            }
        }
    }

    return app.palette().color(QPalette::Window).lightness() < 128;
}

QPalette buildBreezeDarkPalette()
{
    QPalette p;
    const QColor window(QStringLiteral("#2a2e32"));
    const QColor base(QStringLiteral("#1b1e20"));
    const QColor altBase(QStringLiteral("#232629"));
    const QColor button(QStringLiteral("#31363b"));
    const QColor text(QStringLiteral("#fcfcfc"));
    const QColor disabledText(QStringLiteral("#7f8c8d"));
    const QColor highlight(QStringLiteral("#3daee9"));
    const QColor link(QStringLiteral("#2980b9"));

    p.setColor(QPalette::Window, window);
    p.setColor(QPalette::WindowText, text);
    p.setColor(QPalette::Base, base);
    p.setColor(QPalette::AlternateBase, altBase);
    p.setColor(QPalette::ToolTipBase, button);
    p.setColor(QPalette::ToolTipText, text);
    p.setColor(QPalette::Text, text);
    p.setColor(QPalette::Button, button);
    p.setColor(QPalette::ButtonText, text);
    p.setColor(QPalette::BrightText, Qt::white);
    p.setColor(QPalette::Link, link);
    p.setColor(QPalette::Highlight, highlight);
    p.setColor(QPalette::HighlightedText, text);
    p.setColor(QPalette::PlaceholderText, disabledText);

    p.setColor(QPalette::Disabled, QPalette::WindowText, disabledText);
    p.setColor(QPalette::Disabled, QPalette::Text, disabledText);
    p.setColor(QPalette::Disabled, QPalette::ButtonText, disabledText);
    p.setColor(QPalette::Disabled, QPalette::Highlight, QColor(QStringLiteral("#3b4045")));
    p.setColor(QPalette::Disabled, QPalette::HighlightedText, disabledText);
    return p;
}

QPalette buildBreezeLightPalette()
{
    QPalette p;
    const QColor window(QStringLiteral("#eff0f1"));
    const QColor base(QStringLiteral("#ffffff"));
    const QColor altBase(QStringLiteral("#f7f7f7"));
    const QColor button(QStringLiteral("#fcfcfc"));
    const QColor text(QStringLiteral("#232629"));
    const QColor disabledText(QStringLiteral("#7f8c8d"));
    const QColor highlight(QStringLiteral("#3daee9"));
    const QColor link(QStringLiteral("#2980b9"));

    p.setColor(QPalette::Window, window);
    p.setColor(QPalette::WindowText, text);
    p.setColor(QPalette::Base, base);
    p.setColor(QPalette::AlternateBase, altBase);
    p.setColor(QPalette::ToolTipBase, base);
    p.setColor(QPalette::ToolTipText, text);
    p.setColor(QPalette::Text, text);
    p.setColor(QPalette::Button, button);
    p.setColor(QPalette::ButtonText, text);
    p.setColor(QPalette::BrightText, Qt::white);
    p.setColor(QPalette::Link, link);
    p.setColor(QPalette::Highlight, highlight);
    p.setColor(QPalette::HighlightedText, Qt::white);
    p.setColor(QPalette::PlaceholderText, disabledText);

    p.setColor(QPalette::Disabled, QPalette::WindowText, disabledText);
    p.setColor(QPalette::Disabled, QPalette::Text, disabledText);
    p.setColor(QPalette::Disabled, QPalette::ButtonText, disabledText);
    return p;
}
} // namespace

int main(int argc, char **argv)
{
    g_prevMessageHandler = qInstallMessageHandler(filteredMessageHandler);

    // When running from an AppImage, append bundled usr/share to XDG_DATA_DIRS so KF6
    // (KIconTheme, KNotifications) discovers the bundled breeze/breeze-dark icon themes cleanly.
    const QByteArray appDirEnv = qgetenv("APPDIR");
    if (!appDirEnv.isEmpty()) {
        const QByteArray bundledShare = appDirEnv + "/usr/share";
        const QByteArray curXdg = qgetenv("XDG_DATA_DIRS");
        if (curXdg.isEmpty()) {
            qputenv("XDG_DATA_DIRS", "/usr/local/share:/usr/share:" + bundledShare);
        } else if (!curXdg.split(':').contains(bundledShare)) {
            qputenv("XDG_DATA_DIRS", curXdg + ":" + bundledShare);
        }
    }

    QApplication app(argc, argv);

    SingleInstanceGuard instanceGuard;
    if (!instanceGuard.tryAcquire()) {
        return 0;
    }

    const QString configBase = QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation);
    if (!configBase.isEmpty() && QFileInfo::exists(configBase + QStringLiteral("/nexoidrc"))) {
        KSharedConfigPtr cfg = KSharedConfig::openConfig(QStringLiteral("nexoidrc"));
        const bool muteUiSounds = cfg->group(QStringLiteral("MainWindow")).readEntry("MuteUiSounds", false);
        UiSound::setMuted(muteUiSounds);
    }

    const QString desktopEnv = qEnvironmentVariable("XDG_CURRENT_DESKTOP").toLower();
    const bool isKdeSession = desktopEnv.contains(QStringLiteral("kde"))
        || !qEnvironmentVariableIsEmpty("KDE_FULL_SESSION");

    // On non-KDE desktops (XFCE, GNOME, Sway, etc.), activate the bundled Breeze style
    // and matching Breeze Dark/Light palette so checkboxes, buttons, and cards render cleanly.
    if (!isKdeSession) {
        const QStringList styles = QStyleFactory::keys();
        for (const QString &s : styles) {
            if (s.compare(QStringLiteral("breeze"), Qt::CaseInsensitive) == 0) {
                QApplication::setStyle(s);
                break;
            }
        }
        const bool wantDark = detectNonKdeDarkMode(app);
        app.setPalette(wantDark ? buildBreezeDarkPalette() : buildBreezeLightPalette());
    }

    // Support portable/AppImage launches by searching bundled icons next to the executable.
    const QString bundledIcons =
        QDir(QCoreApplication::applicationDirPath() + QStringLiteral("/../share/icons")).canonicalPath();
    if (!bundledIcons.isEmpty()) {
        QStringList searchPaths = QIcon::themeSearchPaths();
        if (!searchPaths.contains(bundledIcons)) {
            searchPaths.prepend(bundledIcons);
            QIcon::setThemeSearchPaths(searchPaths);
        }
    }

    const bool dark = app.palette().color(QPalette::Window).lightness() < 128;
    const QString breezeIcons = dark ? QStringLiteral("breeze-dark") : QStringLiteral("breeze");
    if (!isKdeSession) {
        const QString hostTheme = QIcon::themeName();
        QIcon::setThemeName(breezeIcons);
        if (!hostTheme.isEmpty() && hostTheme.compare(QStringLiteral("Adwaita"), Qt::CaseInsensitive) != 0) {
            QIcon::setFallbackThemeName(hostTheme);
        } else {
            QIcon::setFallbackThemeName(QStringLiteral("hicolor"));
        }
    } else if (QIcon::fallbackThemeName().isEmpty()) {
        QIcon::setFallbackThemeName(breezeIcons);
    }

    // Distinct Wayland app_id so Plasma Task Manager uses the live xdg-toplevel-icon-v1
    // window/taskbar emblem instead of overriding it with nexoid.desktop's launcher icon.
    // Set it only via KAboutData::setApplicationData() so Qt 6.11 registers with
    // org.freedesktop.host.portal.Registry exactly once (avoiding duplicate-ID D-Bus errors).
    KAboutData aboutData(QStringLiteral("nexoid"),
                         QStringLiteral("Nexoid"),
                         QStringLiteral(NEXOID_VERSION));
    aboutData.setDesktopFileName(QStringLiteral("nexoid-live"));
    aboutData.setOrganizationDomain(QByteArrayLiteral("github.com/NityGS"));
    aboutData.setShortDescription(
        QApplication::translate("main", "Multi-purpose tool for Void Linux with KDE Plasma"));
    aboutData.setLicense(KAboutLicense::GPL_V3);
    aboutData.setCopyrightStatement(
        QApplication::translate("main", "© 2026 NityGS & Nexoid contributors"));
    aboutData.setHomepage(QStringLiteral("https://github.com/NityGS/Nexoid"));
    aboutData.addAuthor(QStringLiteral("NityGS"),
                        QApplication::translate("main", "Developer"));

    const QIcon appIcon = QIcon::fromTheme(
        QStringLiteral("nexoid"),
        QIcon::fromTheme(QStringLiteral("edit-clear")));
    const QIcon brandIcon = QIcon::fromTheme(
        QStringLiteral("nexoid-brand"), appIcon);
    aboutData.setProgramLogo(brandIcon);
    KAboutData::setApplicationData(aboutData);

    const QIcon windowIcon = buildWindowIcon(appIcon);
    app.setWindowIcon(windowIcon);

    MainWindow window;
    window.setWindowIcon(windowIcon);
    window.setRelaunchHooks(
        [&instanceGuard]() { instanceGuard.release(); },
        [&instanceGuard]() { instanceGuard.tryAcquire(); });
    QObject::connect(&instanceGuard, &SingleInstanceGuard::activationRequested, &window, [&window]() {
        QWidget *target = QApplication::activeModalWidget();
        if (!target) {
            target = &window;
        }
        if (target->isMinimized()) {
            target->showNormal();
        } else {
            target->show();
        }
        target->raise();
        target->activateWindow();
    });
    window.show();
    if (QWindow *wh = window.windowHandle()) {
        wh->setIcon(windowIcon);
    }
    if (!UiSound::isMuted() && QGuiApplication::platformName() != QLatin1String("offscreen")) {
        QTimer::singleShot(0, &window, []() { UiSound::preload(); });
    }

    return app.exec();
}
