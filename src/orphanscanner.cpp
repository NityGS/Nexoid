#include "orphanscanner.h"

#include "apppathresolver.h"
#include "livestorageanalyzer.h"

#include <QCoreApplication>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QProcess>
#include <QRegularExpression>
#include <QStandardPaths>
#include <algorithm>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace
{
QString cleanAbs(const QString &path)
{
    return QDir::cleanPath(QFileInfo(path).absoluteFilePath());
}

QString compactAlphaNum(const QString &s)
{
    QString out;
    out.reserve(s.size());
    for (const QChar ch : s) {
        if (ch.isLetterOrNumber()) {
            out.append(ch.toLower());
        }
    }
    return out;
}

QString stripTrailingMajorDigit(const QString &s)
{
    if (s.size() > 4 && (s.back() == QLatin1Char('5') || s.back() == QLatin1Char('6'))) {
        return s.left(s.size() - 1);
    }
    return s;
}

bool isGenericFlatpakTail(const QString &tail)
{
    static const QSet<QString> generic = {
        QStringLiteral("client"),
        QStringLiteral("studio"),
        QStringLiteral("desktop"),
        QStringLiteral("app"),
        QStringLiteral("gui"),
        QStringLiteral("browser"),
        QStringLiteral("player"),
        QStringLiteral("editor"),
        QStringLiteral("viewer"),
        QStringLiteral("launcher"),
        QStringLiteral("manager"),
    };
    return generic.contains(tail);
}

void collectDesktopStemsFromDir(const QString &dirPath, QSet<QString> &out)
{
    QDir d(dirPath);
    if (!d.exists()) {
        return;
    }
    const QStringList files = d.entryList({QStringLiteral("*.desktop")}, QDir::Files);
    for (const QString &fileName : files) {
        QString stem = fileName;
        if (stem.endsWith(QStringLiteral(".desktop"), Qt::CaseInsensitive)) {
            stem.chop(8);
        }
        const QString low = stem.toLower();
        out.insert(low);
        const QString tail = low.section(QLatin1Char('.'), -1);
        if (tail.size() >= 3) {
            out.insert(tail);
        }
    }
}

void collectExecutablesFromDir(const QString &dirPath, QSet<QString> &out)
{
    QDir d(dirPath);
    if (!d.exists()) {
        return;
    }
    const QStringList files = d.entryList(QDir::Files | QDir::Executable);
    for (const QString &fn : files) {
        out.insert(fn.toLower());
    }
}

void collectSubdirs(const QString &dirPath, QSet<QString> &out)
{
    QDir d(dirPath);
    if (!d.exists()) {
        return;
    }
    const QStringList dirs = d.entryList(QDir::Dirs | QDir::NoDotAndDotDot);
    for (const QString &id : dirs) {
        out.insert(id);
    }
}

void collectUserRunningProcesses(QSet<QString> &out)
{
    const uid_t myUid = ::getuid();
    const QDir procDir(QStringLiteral("/proc"));
    const QStringList entries = procDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot);
    for (const QString &name : entries) {
        bool okPid = false;
        const int pid = name.toInt(&okPid);
        if (!okPid || pid <= 0) {
            continue;
        }
        const QString base = QStringLiteral("/proc/") + name;
        struct stat st {};
        if (::stat(base.toLocal8Bit().constData(), &st) != 0 || st.st_uid != myUid) {
            continue;
        }
        QFile cf(base + QStringLiteral("/comm"));
        if (cf.open(QIODevice::ReadOnly | QIODevice::Text)) {
            const QString comm = QString::fromUtf8(cf.readAll()).trimmed().toLower();
            if (comm.size() >= 3) {
                out.insert(comm);
            }
        }
    }
}

// Pre-indexed O(1) lookup structure across installed apps, XBPS packages,
// Flatpaks, PATH executables, desktop stems, and live user processes.
struct SoftwareIndex {
    QSet<QString> exactNames;
    QSet<QString> compactNames;
    QSet<QString> dashPrefixes;

    void addToken(const QString &raw)
    {
        const QString low = raw.trimmed().toLower();
        if (low.size() < 2) {
            return;
        }
        exactNames.insert(low);

        const QString noVer = stripTrailingMajorDigit(low);
        if (noVer != low) {
            exactNames.insert(noVer);
        }

        const QString compact = compactAlphaNum(low);
        if (compact.size() >= 4) {
            compactNames.insert(compact);
            const QString compactNoVer = stripTrailingMajorDigit(compact);
            if (compactNoVer.size() >= 4) {
                compactNames.insert(compactNoVer);
            }
        }
    }

    void addReverseDnsId(const QString &id)
    {
        const QString low = id.trimmed().toLower();
        if (low.isEmpty()) {
            return;
        }
        addToken(low);
        const QStringList parts = low.split(QLatin1Char('.'), Qt::SkipEmptyParts);
        if (parts.size() >= 2) {
            const QString &last = parts.last();
            if (last.size() >= 3 && !isGenericFlatpakTail(last)) {
                addToken(last);
            } else if (parts.size() >= 3) {
                const QString &parent = parts.at(parts.size() - 2);
                if (parent.size() >= 3) {
                    addToken(parent);
                }
            }
            if (parts.size() >= 3 && last.size() >= 3) {
                // Also register combined form e.g. obsproject + studio -> obsprojectstudio
                const QString &parent = parts.at(parts.size() - 2);
                if (parent.size() >= 3 && parent != QLatin1String("github") && parent != QLatin1String("gitlab")) {
                    addToken(parent);
                }
            }
        }
    }

    void addXbpsPackage(const QString &pkg)
    {
        const QString low = pkg.trimmed().toLower();
        if (low.isEmpty()) {
            return;
        }
        addToken(low);

        static const QStringList pkgSuffixes = {
            QStringLiteral("-devel"),
            QStringLiteral("-libs"),
            QStringLiteral("-common"),
            QStringLiteral("-data"),
            QStringLiteral("-gui"),
            QStringLiteral("-gtk"),
            QStringLiteral("-qt6"),
            QStringLiteral("-qt5"),
            QStringLiteral("-qt"),
            QStringLiteral("-kde"),
            QStringLiteral("-cli"),
            QStringLiteral("-bin"),
            QStringLiteral("-shell"),
            QStringLiteral("-desktop"),
        };
        for (const QString &suf : pkgSuffixes) {
            if (low.size() > suf.size() + 2 && low.endsWith(suf)) {
                addToken(low.left(low.size() - suf.size()));
            }
        }

        const int dash = low.indexOf(QLatin1Char('-'));
        if (dash >= 4) {
            dashPrefixes.insert(low.left(dash));
        }
    }

    static SoftwareIndex build(const QVector<DesktopAppInfo> &installedApps,
                               const OrphanScanner::EnvironmentSnapshot &env)
    {
        SoftwareIndex idx;
        for (const QString &exe : env.installedExecutables) {
            idx.addToken(exe);
        }
        for (const QString &pkg : env.installedXbpsPackages) {
            idx.addXbpsPackage(pkg);
        }
        for (const QString &stem : env.allDesktopStems) {
            idx.addReverseDnsId(stem);
        }
        for (const QString &fp : env.installedFlatpakIds) {
            idx.addReverseDnsId(fp);
        }
        for (const QString &proc : env.runningProcessNames) {
            idx.addToken(proc);
        }
        for (const DesktopAppInfo &app : installedApps) {
            idx.addReverseDnsId(app.desktopId);
            idx.addToken(app.binaryName);
            idx.addToken(app.name);
            idx.addReverseDnsId(app.flatpakId);
            idx.addToken(app.appImageSlug);
            idx.addXbpsPackage(app.xbpsPackage);
            idx.addToken(app.startupWMClass);
        }
        return idx;
    }

    bool matches(const QString &stem) const
    {
        if (stem.size() < 2) {
            return true;
        }
        const QString low = stem.toLower();
        if (exactNames.contains(low)) {
            return true;
        }

        const QString noVer = stripTrailingMajorDigit(low);
        if (noVer != low && exactNames.contains(noVer)) {
            return true;
        }

        const QString compact = compactAlphaNum(low);
        if (compact.size() >= 4 && compactNames.contains(compact)) {
            return true;
        }
        const QString compactNoVer = stripTrailingMajorDigit(compact);
        if (compactNoVer.size() >= 4 && compactNames.contains(compactNoVer)) {
            return true;
        }

        if (low.size() >= 4 && dashPrefixes.contains(low)) {
            return true;
        }

        if (low.contains(QLatin1Char('.'))) {
            const QString tail = low.section(QLatin1Char('.'), -1);
            if (tail.size() >= 3 && !isGenericFlatpakTail(tail) && exactNames.contains(tail)) {
                return true;
            }
        }
        return false;
    }
};

struct DesktopLauncherInfo {
    QString type;
    QString name;
    QString execLine;
    QString tryExec;
    bool hidden = false;
    bool noDisplay = false;
};

DesktopLauncherInfo parseDesktopEntryHeader(const QString &filePath)
{
    DesktopLauncherInfo info;
    QFile f(filePath);
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return info;
    }
    bool inDesktopEntry = false;
    while (!f.atEnd()) {
        const QString line = QString::fromUtf8(f.readLine()).trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#'))) {
            continue;
        }
        if (line.startsWith(QLatin1Char('[')) && line.endsWith(QLatin1Char(']'))) {
            if (inDesktopEntry) {
                break; // Stop at [Desktop Action ...] or any subsequent group
            }
            inDesktopEntry = (line == QLatin1String("[Desktop Entry]"));
            continue;
        }
        if (!inDesktopEntry) {
            continue;
        }
        const int eq = line.indexOf(QLatin1Char('='));
        if (eq <= 0) {
            continue;
        }
        const QString key = line.left(eq).trimmed();
        const QString val = line.mid(eq + 1).trimmed();
        if (key == QLatin1String("Type")) info.type = val;
        else if (key == QLatin1String("Name")) info.name = val;
        else if (key == QLatin1String("Exec")) info.execLine = val;
        else if (key == QLatin1String("TryExec")) info.tryExec = val;
        else if (key == QLatin1String("Hidden")) info.hidden = (val.compare(QLatin1String("true"), Qt::CaseInsensitive) == 0);
        else if (key == QLatin1String("NoDisplay")) info.noDisplay = (val.compare(QLatin1String("true"), Qt::CaseInsensitive) == 0);
    }
    return info;
}

QStringList splitExecTokens(const QString &execLine)
{
    QStringList tokens;
    QString current;
    QChar quote;
    bool escaped = false;
    for (int i = 0; i < execLine.size(); ++i) {
        const QChar ch = execLine.at(i);
        if (escaped) {
            current.append(ch);
            escaped = false;
            continue;
        }
        if (ch == QLatin1Char('\\') && quote != QLatin1Char('\'')) {
            escaped = true;
            continue;
        }
        if (!quote.isNull()) {
            if (ch == quote) {
                quote = QChar();
            } else {
                current.append(ch);
            }
            continue;
        }
        if (ch == QLatin1Char('"') || ch == QLatin1Char('\'')) {
            quote = ch;
            continue;
        }
        if (ch.isSpace()) {
            if (!current.isEmpty()) {
                tokens.append(current);
                current.clear();
            }
            continue;
        }
        current.append(ch);
    }
    if (!current.isEmpty()) {
        tokens.append(current);
    }
    return tokens;
}

bool isSafeHelperCommand(const QString &cmdLower)
{
    static const QSet<QString> helpers = {
        QStringLiteral("xdg-open"),
        QStringLiteral("kioclient"),
        QStringLiteral("kioclient5"),
        QStringLiteral("kioclient6"),
        QStringLiteral("dbus-send"),
        QStringLiteral("qdbus"),
        QStringLiteral("qdbus6"),
        QStringLiteral("qdbus-qt6"),
        QStringLiteral("xprop"),
        QStringLiteral("xrandr"),
        QStringLiteral("setxkbmap"),
        QStringLiteral("sh"),
        QStringLiteral("bash"),
        QStringLiteral("dash"),
        QStringLiteral("fish"),
        QStringLiteral("zsh"),
        QStringLiteral("true"),
        QStringLiteral("false"),
        QStringLiteral("sleep"),
        QStringLiteral("kdialog"),
        QStringLiteral("notify-send"),
    };
    return helpers.contains(cmdLower);
}

bool isWrapperCommand(const QString &cmdLower)
{
    static const QSet<QString> wrappers = {
        QStringLiteral("env"),
        QStringLiteral("kstart"),
        QStringLiteral("kstart5"),
        QStringLiteral("kstart6"),
        QStringLiteral("prime-run"),
        QStringLiteral("gamemoderun"),
        QStringLiteral("mangohud"),
        QStringLiteral("nice"),
        QStringLiteral("ionice"),
        QStringLiteral("nohup"),
        QStringLiteral("setsid"),
        QStringLiteral("firejail"),
    };
    return wrappers.contains(cmdLower);
}

bool executableExists(const QString &cmd,
                      const OrphanScanner::EnvironmentSnapshot &env,
                      bool usingOverrideEnv)
{
    if (cmd.isEmpty()) {
        return true;
    }
    if (cmd.startsWith(QLatin1Char('/'))) {
        return QFileInfo::exists(cmd);
    }
    const QString low = cmd.toLower();
    if (env.installedExecutables.contains(low)) {
        return true;
    }
    if (!usingOverrideEnv) {
        return !QStandardPaths::findExecutable(cmd).isEmpty();
    }
    return false;
}
} // namespace

OrphanScanner::OrphanScanner(const QString &homeDir)
    : m_homeDir(cleanAbs(homeDir.isEmpty() ? QDir::homePath() : homeDir))
{
}

OrphanScanner::EnvironmentSnapshot OrphanScanner::captureEnvironment(
    const QString &homeDir,
    const QSet<QString> *preloadedXbpsPackages,
    const QSet<QString> *preloadedRunningProcesses)
{
    const QString home = cleanAbs(homeDir.isEmpty() ? QDir::homePath() : homeDir);
    EnvironmentSnapshot env;
    env.populated = true;

    // 1. Installed Flatpaks & runtimes (system + user)
    collectSubdirs(QStringLiteral("/var/lib/flatpak/app"), env.installedFlatpakIds);
    collectSubdirs(home + QStringLiteral("/.local/share/flatpak/app"), env.installedFlatpakIds);
    collectSubdirs(QStringLiteral("/var/lib/flatpak/runtime"), env.installedFlatpakRuntimes);
    collectSubdirs(home + QStringLiteral("/.local/share/flatpak/runtime"), env.installedFlatpakRuntimes);

    // 2. Installed XBPS packages on Void Linux (reused from caller when available)
    if (preloadedXbpsPackages) {
        env.installedXbpsPackages = *preloadedXbpsPackages;
    } else {
        const QString xbpsQuery = QStandardPaths::findExecutable(QStringLiteral("xbps-query"));
        if (!xbpsQuery.isEmpty()) {
            QProcess proc;
            proc.start(xbpsQuery, {QStringLiteral("-l")});
            if (!proc.waitForFinished(10000)) {
                proc.kill();
                proc.waitForFinished(1000);
            } else if (proc.exitCode() == 0) {
                const QString output = QString::fromUtf8(proc.readAllStandardOutput());
                const QStringList lines = output.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
                for (const QString &line : lines) {
                    const QStringList cols = line.split(QLatin1Char(' '), Qt::SkipEmptyParts);
                    if (cols.size() >= 2) {
                        const QString pkgVer = cols.at(1);
                        const int lastDash = pkgVer.lastIndexOf(QLatin1Char('-'));
                        const QString pkgName = (lastDash > 0 ? pkgVer.left(lastDash) : pkgVer).toLower();
                        env.installedXbpsPackages.insert(pkgName);
                    }
                }
            }
        }
    }

    // 3. Executables in standard bin dirs + PATH (canonicalized so /bin, /sbin, /usr/sbin -> /usr/bin scan once)
    QSet<QString> binDirs;
    auto addCanonicalBinDir = [&binDirs](const QString &dirPath) {
        if (dirPath.isEmpty()) {
            return;
        }
        const QString canon = QFileInfo(dirPath).canonicalFilePath();
        if (!canon.isEmpty()) {
            binDirs.insert(canon);
        }
    };
    addCanonicalBinDir(QStringLiteral("/usr/bin"));
    addCanonicalBinDir(QStringLiteral("/usr/local/bin"));
    addCanonicalBinDir(home + QStringLiteral("/.local/bin"));
    addCanonicalBinDir(home + QStringLiteral("/.opencode/bin"));
    const QString pathEnv = qEnvironmentVariable("PATH");
    for (const QString &p : pathEnv.split(QLatin1Char(':'), Qt::SkipEmptyParts)) {
        addCanonicalBinDir(p);
    }
    for (const QString &dir : binDirs) {
        collectExecutablesFromDir(dir, env.installedExecutables);
    }

    // 4. All .desktop stems (including NoDisplay=true so background KDE components aren't flagged)
    collectDesktopStemsFromDir(QStringLiteral("/usr/share/applications"), env.allDesktopStems);
    collectDesktopStemsFromDir(QStringLiteral("/usr/local/share/applications"), env.allDesktopStems);
    collectDesktopStemsFromDir(home + QStringLiteral("/.local/share/applications"), env.allDesktopStems);
    collectDesktopStemsFromDir(QStringLiteral("/var/lib/flatpak/exports/share/applications"), env.allDesktopStems);
    collectDesktopStemsFromDir(home + QStringLiteral("/.local/share/flatpak/exports/share/applications"), env.allDesktopStems);

    // 5. Running user processes (reuse ProcessMonitor snapshot when available)
    if (preloadedRunningProcesses) {
        env.runningProcessNames = *preloadedRunningProcesses;
    } else {
        collectUserRunningProcesses(env.runningProcessNames);
    }

    return env;
}

bool OrphanScanner::isSystemOwnedEntry(const QString &entryName, EntryCategory category)
{
    Q_UNUSED(category);
    const QString low = entryName.toLower();

    static const QSet<QString> exact = {
        // KDE / Plasma / Qt / Freedesktop core
        QStringLiteral("kde"),
        QStringLiteral("kdedefaults"),
        QStringLiteral("kdeglobals"),
        QStringLiteral("kglobalshortcutsrc"),
        QStringLiteral("kglobalshortcutsstaterc"),
        QStringLiteral("kconf_update"),
        QStringLiteral("kconf_updaterc"),
        QStringLiteral("kio"),
        QStringLiteral("kiorc"),
        QStringLiteral("kiostaterc"),
        QStringLiteral("kioexec"),
        QStringLiteral("kioworker"),
        QStringLiteral("kcookiejar"),
        QStringLiteral("knewstuff3"),
        QStringLiteral("kpackage"),
        QStringLiteral("kservices5"),
        QStringLiteral("kservices6"),
        QStringLiteral("knotifications5"),
        QStringLiteral("knotifications6"),
        QStringLiteral("ktimezonedrc"),
        QStringLiteral("ktrashrc"),
        QStringLiteral("krunner"),
        QStringLiteral("krunnerrc"),
        QStringLiteral("klipper"),
        QStringLiteral("kickerstaterc"),
        QStringLiteral("ksmserverrc"),
        QStringLiteral("ksmserver-logout-greeter"),
        QStringLiteral("ksplash"),
        QStringLiteral("ksplashrc"),
        QStringLiteral("ksvg-elements"),
        QStringLiteral("kcmshell6"),
        QStringLiteral("kcminputrc"),
        QStringLiteral("khotkeysrc"),
        QStringLiteral("klaunchrc"),
        QStringLiteral("kservicemenurc"),
        QStringLiteral("kuriikwsfilterrc"),
        QStringLiteral("kfontinst"),
        QStringLiteral("kxkb"),
        QStringLiteral("kxkbrc"),
        QStringLiteral("breeze"),
        QStringLiteral("breezerc"),
        QStringLiteral("oxygen"),
        QStringLiteral("aurorae"),
        QStringLiteral("color-schemes"),
        QStringLiteral("cursors"),
        QStringLiteral("drkonqi"),
        QStringLiteral("baloo"),
        QStringLiteral("baloofilerc"),
        QStringLiteral("baloofileinformationrc"),
        QStringLiteral("bluedevilglobalrc"),
        QStringLiteral("powerdevilrc"),
        QStringLiteral("powermanagementprofilesrc"),
        QStringLiteral("session"),
        QStringLiteral("autostart"),
        QStringLiteral("autostart-scripts"),
        QStringLiteral("environment.d"),
        QStringLiteral("menus"),
        QStringLiteral("applications"),
        QStringLiteral("icons"),
        QStringLiteral("icon-cache.kcache"),
        QStringLiteral("trash"),
        QStringLiteral("flatpak"),
        QStringLiteral("thumbnails"),
        QStringLiteral("appstream"),
        QStringLiteral("libaccounts-glib"),
        QStringLiteral("libkunitconversion"),
        QStringLiteral("org.kde.unitconversion"),
        QStringLiteral("kxmlgui5"),
        QStringLiteral("kxmlgui6"),
        QStringLiteral("mime"),
        QStringLiteral("mimeapps.list"),
        QStringLiteral("xdg-user-dirs"),
        QStringLiteral("wallpaper"),
        QStringLiteral("wallpapers"),
        QStringLiteral("fonts"),
        QStringLiteral("themes"),
        QStringLiteral("sounds"),
        QStringLiteral("color"),
        QStringLiteral("icc"),
        QStringLiteral("locale"),
        QStringLiteral("man"),
        QStringLiteral("info"),
        QStringLiteral("doc"),
        QStringLiteral("emaildefaults"),
        QStringLiteral("emailidentities"),

        // Security, PKI, Keyrings, Service supervisors
        QStringLiteral("pki"),
        QStringLiteral("nssdb"),
        QStringLiteral("keyrings"),
        QStringLiteral("ca-certificates"),
        QStringLiteral("gvfs-metadata"),
        QStringLiteral("dbus-1"),
        QStringLiteral("systemd"),
        QStringLiteral("runit"),
        QStringLiteral("sddm"),

        // Audio, GPU, Toolkits, Input, Fonts, Display
        QStringLiteral("pipewire"),
        QStringLiteral("wireplumber"),
        QStringLiteral("pulse"),
        QStringLiteral("alsa"),
        QStringLiteral("asound.state"),
        QStringLiteral("nvidia"),
        QStringLiteral("vulkan"),
        QStringLiteral("wayland"),
        QStringLiteral("xorg"),
        QStringLiteral("dconf"),
        QStringLiteral("glib-2.0"),
        QStringLiteral("gio"),
        QStringLiteral("gstreamer-1.0"),
        QStringLiteral("ibus"),
        QStringLiteral("fcitx"),
        QStringLiteral("fcitx5"),
        QStringLiteral("xsettingsd"),
        QStringLiteral("fontconfig"),
        QStringLiteral("qtproject.conf"),
        QStringLiteral("trolltech.conf"),
        QStringLiteral("qtlocation"),
        QStringLiteral("gtk-3.0"),
        QStringLiteral("gtk-4.0"),
        QStringLiteral("gtk-2.0"),
        QStringLiteral("gtkrc"),
        QStringLiteral("gtkrc-2.0"),

        // Shell / CLI / standard user files
        QStringLiteral("fish"),
        QStringLiteral("bash"),
        QStringLiteral("bash-completion"),
        QStringLiteral("zsh"),
        QStringLiteral("bash_history"),
        QStringLiteral("zsh_history"),
        QStringLiteral("sh_history"),
        QStringLiteral("lesshst"),
        QStringLiteral("python_history"),
        QStringLiteral("node_repl_history"),
        QStringLiteral("sqlite_history"),
        QStringLiteral("gdb_history"),
        QStringLiteral("user-dirs.dirs"),
        QStringLiteral("user-dirs.locale"),
        QStringLiteral("recently-used.xbel"),
        QStringLiteral("plasma-autostart-boot-id"),
        QStringLiteral("antigravity"),
        QStringLiteral("nix"),
        QStringLiteral("log"),
    };

    if (exact.contains(low)) {
        return true;
    }

    static const QStringList prefixes = {
        QStringLiteral("plasma"),
        QStringLiteral("kwin"),
        QStringLiteral("kded"),
        QStringLiteral("kscreen"),
        QStringLiteral("kactivitymanagerd"),
        QStringLiteral("kwallet"),
        QStringLiteral("ksycoca"),
        QStringLiteral("kcm_"),
        QStringLiteral("org.kde."),
        QStringLiteral("polkit-kde"),
        QStringLiteral("xdg-desktop-portal"),
        QStringLiteral("mesa_shader_cache"),
        QStringLiteral("qtshadercache"),
        QStringLiteral("qt_compose_cache"),
        QStringLiteral("event-sound-cache"),
        QStringLiteral("user-places.xbel"),
        QStringLiteral("recently-used.xbel"),
        QStringLiteral("startupconfig"),
        QStringLiteral("gtk-"),
    };

    for (const QString &pref : prefixes) {
        if (low.startsWith(pref)) {
            return true;
        }
    }
    return false;
}

QString OrphanScanner::normalizeStem(const QString &entryName)
{
    QString s = entryName.trimmed().toLower();
    if (s.startsWith(QStringLiteral("userfeedback."))) {
        s = s.mid(13);
    }

    // Strip trailing backup/lock/temp extensions first so e.g. "katerc.bak" -> "katerc" -> "kate"
    while (s.endsWith(QLatin1Char('~')) && s.size() > 3) {
        s.chop(1);
    }
    static const QStringList trailingTempSuffixes = {
        QStringLiteral(".tbcache"),
        QStringLiteral(".kcache"),
        QStringLiteral(".orig"),
        QStringLiteral(".lock"),
        QStringLiteral(".bak"),
        QStringLiteral(".old"),
        QStringLiteral(".tmp"),
        QStringLiteral(".new"),
    };
    for (const QString &suf : trailingTempSuffixes) {
        if (s.size() > suf.size() + 2 && s.endsWith(suf)) {
            s.chop(suf.size());
            break;
        }
    }

    static const QStringList suffixes = {
        QStringLiteral("staterc"),
        QStringLiteral(".sqlite3"),
        QStringLiteral(".sqlite"),
        QStringLiteral(".jsonc"),
        QStringLiteral(".plist"),
        QStringLiteral(".conf"),
        QStringLiteral(".json"),
        QStringLiteral(".toml"),
        QStringLiteral(".yaml"),
        QStringLiteral(".xbel"),
        QStringLiteral(".yml"),
        QStringLiteral(".ini"),
        QStringLiteral(".cfg"),
        QStringLiteral(".log"),
        QStringLiteral(".xml"),
        QStringLiteral(".db"),
        QStringLiteral("rc"),
    };
    for (const QString &suf : suffixes) {
        if (s.size() > suf.size() + 2 && s.endsWith(suf)) {
            s.chop(suf.size());
            break;
        }
    }
    return s.trimmed();
}

bool OrphanScanner::isPlasmaOverrideFile(const QString &overridePath)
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

bool OrphanScanner::isFlatpakBrowserStubDir(const QString &appDir)
{
    // KDE plasma-browser-integration creates empty or native-messaging-hosts-only stubs
    // inside ~/.var/app/<browser-id>/ for browsers that aren't even installed.
    int totalFiles = 0;
    qint64 totalBytes = 0;
    bool hasNonStubContent = false;

    QDirIterator it(appDir,
                    QDir::Files | QDir::Hidden | QDir::NoDotAndDotDot,
                    QDirIterator::Subdirectories);
    while (it.hasNext()) {
        it.next();
        ++totalFiles;
        const QFileInfo fi = it.fileInfo();
        totalBytes += fi.size();
        const QString rel = fi.absoluteFilePath().mid(appDir.size());
        if (!rel.contains(QStringLiteral("native-messaging-hosts"), Qt::CaseInsensitive)
            && !rel.contains(QStringLiteral("plasma_browser_integration"), Qt::CaseInsensitive)) {
            hasNonStubContent = true;
            break;
        }
        if (totalFiles > 8 || totalBytes > 16384) {
            hasNonStubContent = true;
            break;
        }
    }

    return !hasNonStubContent;
}

QVector<OrphanItem> OrphanScanner::scan(const QVector<DesktopAppInfo> &installedApps,
                                        const AppPathResolver &resolver,
                                        const EnvironmentSnapshot *overrideEnv) const
{
    const bool usingOverrideEnv = (overrideEnv && overrideEnv->populated);
    const EnvironmentSnapshot env = usingOverrideEnv
        ? *overrideEnv
        : captureEnvironment(m_homeDir);

    const SoftwareIndex swIndex = SoftwareIndex::build(installedApps, env);

    // Build set of all paths already claimed by installed apps (including hidden Terminal=true apps!)
    QSet<QString> claimedPaths;
    QSet<QString> claimedAncestors;
    auto addClaimedPath = [&](const QString &absPath) {
        const QString cleaned = cleanAbs(absPath);
        if (cleaned.isEmpty() || claimedPaths.contains(cleaned)) {
            return;
        }
        claimedPaths.insert(cleaned);
        int slash = cleaned.lastIndexOf(QLatin1Char('/'));
        while (slash > 0) {
            const QString parent = cleaned.left(slash);
            if (claimedAncestors.contains(parent)) {
                break;
            }
            claimedAncestors.insert(parent);
            slash = cleaned.lastIndexOf(QLatin1Char('/'), slash - 1);
        }
    };

    QSet<QString> activeFlatpaks = env.installedFlatpakIds;
    QSet<QString> activeFlatpaksLower;
    activeFlatpaksLower.reserve(activeFlatpaks.size() + 8);
    for (const QString &fp : activeFlatpaks) {
        activeFlatpaksLower.insert(fp.toLower());
    }
    for (const DesktopAppInfo &app : installedApps) {
        if (!app.flatpakId.isEmpty()) {
            activeFlatpaks.insert(app.flatpakId);
            activeFlatpaksLower.insert(app.flatpakId.toLower());
        }
        for (const AppDataPath &p : app.paths) {
            addClaimedPath(p.path);
        }
    }

    // Cross-reference curated rules.json:
    // - If a curated app IS installed, claim all of its known paths (prevents false positives
    //   on non-obvious vendor folders like ~/.config/dmitry-s93 for MControlCenter).
    // - If a curated app is NOT installed, remember its known path -> app label for clearer hints.
    QHash<QString, QString> uninstalledCuratedPathToApp;
    for (const AppPathResolver::CuratedRule &rule : resolver.rules()) {
        bool ruleInstalled = false;
        for (const QString &fp : rule.flatpakIds) {
            if (activeFlatpaksLower.contains(fp)) {
                ruleInstalled = true;
                break;
            }
        }
        if (!ruleInstalled) {
            for (const QString &bin : rule.binaries) {
                if (swIndex.matches(bin)) {
                    ruleInstalled = true;
                    break;
                }
            }
        }
        if (!ruleInstalled) {
            for (const QString &did : rule.desktopIds) {
                if (swIndex.matches(did)) {
                    ruleInstalled = true;
                    break;
                }
            }
        }

        const QString ruleLabel = !rule.binaries.isEmpty()
            ? rule.binaries.first()
            : (!rule.desktopIds.isEmpty() ? rule.desktopIds.first()
                                          : (!rule.flatpakIds.isEmpty() ? rule.flatpakIds.first() : QString()));
        for (const AppPathResolver::CuratedEntry &entry : rule.entries) {
            const QString abs = cleanAbs(m_homeDir + QLatin1Char('/') + entry.relativePath);
            if (ruleInstalled) {
                addClaimedPath(abs);
            } else if (!ruleLabel.isEmpty()) {
                uninstalledCuratedPathToApp.insert(abs, ruleLabel);
            }
        }
    }

    // O(pathDepth) check for exact match, claimed ancestor, or claimed descendant.
    auto isClaimed = [&](const QString &absPath) {
        const QString cleaned = cleanAbs(absPath);
        if (claimedPaths.contains(cleaned) || claimedAncestors.contains(cleaned)) {
            return true;
        }
        int slash = cleaned.lastIndexOf(QLatin1Char('/'));
        while (slash > 0) {
            if (claimedPaths.contains(cleaned.left(slash))) {
                return true;
            }
            slash = cleaned.lastIndexOf(QLatin1Char('/'), slash - 1);
        }
        return false;
    };

    QVector<OrphanItem> orphans;
    QSet<QString> seenOrphanPaths;
    auto addOrphan = [&](OrphanItem item) {
        const QString key = cleanAbs(item.path);
        if (seenOrphanPaths.contains(key)) {
            return;
        }
        seenOrphanPaths.insert(key);
        orphans.append(std::move(item));
    };

    // ---- 1. Orphan Flatpak directories in ~/.var/app/ ----
    const QString varAppDir = m_homeDir + QStringLiteral("/.var/app");
    if (QDir(varAppDir).exists()) {
        const QFileInfoList fpEntries = QDir(varAppDir).entryInfoList(
            QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
        for (const QFileInfo &fi : fpEntries) {
            const QString appId = fi.fileName();
            if (activeFlatpaks.contains(appId) || env.installedFlatpakRuntimes.contains(appId)) {
                continue;
            }
            const QString absPath = cleanAbs(fi.absoluteFilePath());
            if (resolver.isProtectedPath(absPath)) {
                continue;
            }

            OrphanItem item;
            item.path = absPath;
            item.appHint = appId;
            item.category = EntryCategory::Data;
            item.isFlatpak = true;
            item.isDirectory = true;
            item.isBrowserIntegrationStub = isFlatpakBrowserStubDir(absPath);
            if (item.isBrowserIntegrationStub) {
                item.reason = QCoreApplication::translate(
                    "OrphanScanner",
                    "Uninstalled Flatpak browser stub (auto-created by KDE plasma-browser-integration)");
            } else {
                item.reason = QCoreApplication::translate(
                    "OrphanScanner",
                    "Flatpak app '%1' is not installed")
                    .arg(appId);
            }
            const auto insp = LiveStorageAnalyzer::inspectPath(absPath, EntryCategory::Data);
            item.note = insp.summary;
            item.contentSummary = insp.fileContentSummary;
            addOrphan(std::move(item));
        }
    }

    // ---- 2. Orphan Flatpak per-app overrides in ~/.local/share/flatpak/overrides/ ----
    const QString overridesDir = m_homeDir + QStringLiteral("/.local/share/flatpak/overrides");
    if (QDir(overridesDir).exists()) {
        const QFileInfoList ovEntries = QDir(overridesDir).entryInfoList(
            QDir::Files | QDir::NoDotAndDotDot, QDir::Name);
        for (const QFileInfo &fi : ovEntries) {
            const QString appId = fi.fileName();
            if (appId == QLatin1String("global")
                || activeFlatpaks.contains(appId)
                || env.installedFlatpakRuntimes.contains(appId)) {
                continue;
            }
            const QString absPath = cleanAbs(fi.absoluteFilePath());
            if (resolver.isProtectedPath(absPath)) {
                continue;
            }

            OrphanItem item;
            item.path = absPath;
            item.appHint = appId;
            item.category = EntryCategory::FlatpakOverride;
            item.isFlatpak = true;
            item.isDirectory = false;
            item.isBrowserIntegrationStub = isPlasmaOverrideFile(absPath);
            item.reason = item.isBrowserIntegrationStub
                ? QCoreApplication::translate(
                      "OrphanScanner",
                      "KDE plasma-browser-integration override for uninstalled browser '%1'")
                      .arg(appId)
                : QCoreApplication::translate(
                      "OrphanScanner",
                      "Flatpak override for uninstalled app '%1'")
                      .arg(appId);
            const auto insp = LiveStorageAnalyzer::inspectPath(absPath, EntryCategory::FlatpakOverride);
            item.note = insp.summary;
            item.contentSummary = insp.fileContentSummary;
            addOrphan(std::move(item));
        }
    }

    // ---- 3. Orphan XDG leftovers & broken symlinks in ~/.config, ~/.cache, ~/.local/state, ~/.local/share ----
    struct ScanRoot {
        QString relDir;
        EntryCategory category;
    };
    const QVector<ScanRoot> roots = {
        {QStringLiteral(".config"), EntryCategory::Config},
        {QStringLiteral(".cache"), EntryCategory::Cache},
        {QStringLiteral(".local/state"), EntryCategory::State},
        {QStringLiteral(".local/share"), EntryCategory::Data},
    };

    static const QSet<QString> corePlasmaUserFeedback = {
        QStringLiteral("org.kde.plasmashell"),
        QStringLiteral("org.kde.kwin"),
        QStringLiteral("org.kde.systemsettings"),
        QStringLiteral("org.kde.krunner"),
        QStringLiteral("org.kde.discover"),
        QStringLiteral("org.kde.kded"),
        QStringLiteral("org.kde.kded6"),
        QStringLiteral("org.kde.kinfocenter"),
    };

    for (const ScanRoot &root : roots) {
        const QString dirPath = m_homeDir + QLatin1Char('/') + root.relDir;
        QDir dir(dirPath);
        if (!dir.exists()) {
            continue;
        }
        // Include QDir::System so dangling symlinks are returned, then ignore sockets/FIFOs/devices
        const QFileInfoList entries = dir.entryInfoList(
            QDir::AllEntries | QDir::System | QDir::NoDotAndDotDot,
            QDir::Name);
        for (const QFileInfo &fi : entries) {
            const bool isSym = fi.isSymLink();
            const bool isBrokenSym = isSym && !QFileInfo::exists(fi.symLinkTarget());
            if (!isSym && !fi.isFile() && !fi.isDir()) {
                continue; // Skip UNIX sockets, FIFOs, or device nodes
            }

            const QString name = fi.fileName();
            const QString absPath = cleanAbs(fi.absoluteFilePath());

            if (resolver.isProtectedPath(absPath) || isClaimed(absPath)) {
                continue;
            }

            if (isBrokenSym) {
                OrphanItem item;
                item.path = absPath;
                item.appHint = normalizeStem(name);
                item.category = root.category;
                item.isBrokenSymlink = true;
                item.isDirectory = false;
                item.reason = QCoreApplication::translate(
                    "OrphanScanner",
                    "Broken symlink pointing to missing target '%1'")
                    .arg(fi.symLinkTarget());
                addOrphan(std::move(item));
                continue;
            }

            if (isSystemOwnedEntry(name, root.category)) {
                continue;
            }

            const QString lowName = name.toLower();
            const QString stem = normalizeStem(name);

            // Smart handling for KDE UserFeedback.<appId> files (catch uninstalled KDE apps, keep core Plasma)
            if (lowName.startsWith(QStringLiteral("userfeedback."))) {
                if (corePlasmaUserFeedback.contains(stem) || swIndex.matches(stem)) {
                    continue;
                }
            } else if (swIndex.matches(stem)) {
                continue;
            }

            const QString curatedApp = uninstalledCuratedPathToApp.value(absPath);

            OrphanItem item;
            item.path = absPath;
            item.appHint = curatedApp.isEmpty() ? stem : curatedApp;
            item.category = root.category;
            item.isFlatpak = false;
            item.isDirectory = fi.isDir() && !isSym;
            if (!curatedApp.isEmpty()) {
                item.reason = QCoreApplication::translate(
                    "OrphanScanner",
                    "Leftover from uninstalled app '%1' (matched curated app rule)")
                    .arg(curatedApp);
            } else {
                item.reason = QCoreApplication::translate(
                    "OrphanScanner",
                    "No matching installed app, XBPS package, or binary found for '%1'")
                    .arg(stem);
            }

            const auto insp = LiveStorageAnalyzer::inspectPath(absPath, root.category);
            item.note = insp.summary;
            item.contentSummary = insp.fileContentSummary;
            addOrphan(std::move(item));
        }
    }

    // ---- 4. Orphaned KDE per-app UI customization folders inside ~/.local/share/kxmlgui5 & kxmlgui6 ----
    static const QSet<QString> coreKxmlguiFolders = {
        QStringLiteral("kparts"),
        QStringLiteral("khtml"),
        QStringLiteral("ktexteditor"),
        QStringLiteral("kxmlgui"),
        QStringLiteral("plasma"),
        QStringLiteral("kwin"),
        QStringLiteral("kded"),
        QStringLiteral("kio"),
        QStringLiteral("konqueror"),
    };
    for (const QString &kxmlRel : {QStringLiteral(".local/share/kxmlgui5"), QStringLiteral(".local/share/kxmlgui6")}) {
        const QDir kxmlDir(m_homeDir + QLatin1Char('/') + kxmlRel);
        if (!kxmlDir.exists()) {
            continue;
        }
        const QFileInfoList subDirs = kxmlDir.entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
        for (const QFileInfo &fi : subDirs) {
            const QString appName = fi.fileName();
            const QString low = appName.toLower();
            const QString absPath = cleanAbs(fi.absoluteFilePath());
            if (coreKxmlguiFolders.contains(low) || resolver.isProtectedPath(absPath) || isClaimed(absPath)) {
                continue;
            }
            if (swIndex.matches(normalizeStem(appName))) {
                continue;
            }
            OrphanItem item;
            item.path = absPath;
            item.appHint = low;
            item.category = EntryCategory::Config;
            item.isDirectory = true;
            item.reason = QCoreApplication::translate(
                "OrphanScanner",
                "Orphaned KDE UI layout folder for uninstalled app '%1'")
                .arg(appName);
            const auto insp = LiveStorageAnalyzer::inspectPath(absPath, EntryCategory::Config);
            item.note = insp.summary;
            item.contentSummary = insp.fileContentSummary;
            addOrphan(std::move(item));
        }
    }

    // ---- 5. Broken user .desktop launchers & autostart entries ----
    struct LauncherScanDir {
        QString relDir;
        EntryCategory category;
        bool isAutostart;
    };
    const QVector<LauncherScanDir> launcherDirs = {
        {QStringLiteral(".local/share/applications"), EntryCategory::Data, false},
        {QStringLiteral(".config/autostart"), EntryCategory::Config, true},
    };
    static const QRegularExpression absPathInShellRe(QStringLiteral("(?:^|[\\s\"';&|])(/(?:[A-Za-z0-9_.+@-]+/)*[A-Za-z0-9_.+@-]+)"));

    for (const LauncherScanDir &ld : launcherDirs) {
        const QDir dir(m_homeDir + QLatin1Char('/') + ld.relDir);
        if (!dir.exists()) {
            continue;
        }
        const QFileInfoList files = dir.entryInfoList({QStringLiteral("*.desktop")}, QDir::Files | QDir::System, QDir::Name);
        for (const QFileInfo &fi : files) {
            const QString absPath = cleanAbs(fi.absoluteFilePath());
            if (resolver.isProtectedPath(absPath) || isClaimed(absPath)) {
                continue;
            }

            if (fi.isSymLink() && !QFileInfo::exists(fi.symLinkTarget())) {
                OrphanItem item;
                item.path = absPath;
                item.appHint = fi.completeBaseName();
                item.category = ld.category;
                item.isBrokenLauncher = true;
                item.isBrokenSymlink = true;
                item.reason = QCoreApplication::translate(
                    "OrphanScanner",
                    "Broken desktop launcher symlink pointing to missing target '%1'")
                    .arg(fi.symLinkTarget());
                addOrphan(std::move(item));
                continue;
            }

            const DesktopLauncherInfo dli = parseDesktopEntryHeader(absPath);
            // Skip Hidden=true (intentional user autostart/menu mask) and non-Application entries
            if (dli.hidden || (!dli.type.isEmpty() && dli.type.compare(QLatin1String("Application"), Qt::CaseInsensitive) != 0)) {
                continue;
            }
            if (!ld.isAutostart && dli.noDisplay
                && (QFileInfo::exists(QStringLiteral("/usr/share/applications/") + fi.fileName())
                    || QFileInfo::exists(QStringLiteral("/usr/local/share/applications/") + fi.fileName()))) {
                continue; // Intentional user override hiding a system desktop entry
            }

            QString missingTarget;
            bool missingFlatpak = false;

            // Check TryExec= first when present
            if (!dli.tryExec.isEmpty() && !executableExists(dli.tryExec, env, usingOverrideEnv)) {
                missingTarget = dli.tryExec;
            } else if (!dli.execLine.isEmpty()) {
                const QStringList tokens = splitExecTokens(dli.execLine);
                int idx = 0;
                // Unwrap wrapper commands and leading KEY=VALUE assignments
                while (idx < tokens.size()) {
                    const QString &tok = tokens.at(idx);
                    if (tok.contains(QLatin1Char('=')) && !tok.startsWith(QLatin1Char('/'))) {
                        ++idx;
                        continue;
                    }
                    const QString base = QFileInfo(tok).fileName().toLower();
                    if (isWrapperCommand(base)) {
                        ++idx;
                        while (idx < tokens.size() && tokens.at(idx).startsWith(QLatin1Char('-'))) {
                            ++idx;
                        }
                        continue;
                    }
                    break;
                }

                if (idx < tokens.size()) {
                    const QString cmd = tokens.at(idx);
                    const QString cmdBase = QFileInfo(cmd).fileName().toLower();

                    if (cmdBase == QLatin1String("flatpak") && idx + 1 < tokens.size()
                        && tokens.at(idx + 1) == QLatin1String("run")) {
                        // Extract Flatpak App ID (first non-flag argument after "flatpak run")
                        for (int j = idx + 2; j < tokens.size(); ++j) {
                            const QString &arg = tokens.at(j);
                            if (arg.startsWith(QLatin1Char('-')) || arg.startsWith(QLatin1Char('%'))) {
                                continue;
                            }
                            const QString appId = arg.section(QLatin1Char('/'), 0, 0);
                            if (appId.contains(QLatin1Char('.')) && !activeFlatpaks.contains(appId)) {
                                missingTarget = appId;
                                missingFlatpak = true;
                            }
                            break;
                        }
                    } else if ((cmdBase == QLatin1String("sh") || cmdBase == QLatin1String("bash") || cmdBase == QLatin1String("dash"))
                               && idx + 2 < tokens.size()
                               && (tokens.at(idx + 1) == QLatin1String("-c") || tokens.at(idx + 1) == QLatin1String("-lc"))) {
                        // Shell wrapper (e.g. Wayland wrapper): check explicit absolute binary paths inside script
                        const QString script = tokens.at(idx + 2);
                        QStringList candidateAbsPaths;
                        auto mit = absPathInShellRe.globalMatch(script);
                        while (mit.hasNext()) {
                            const QString p = mit.next().captured(1);
                            if (p.startsWith(QStringLiteral("/dev/"))
                                || p.startsWith(QStringLiteral("/tmp/"))
                                || p.startsWith(QStringLiteral("/proc/"))
                                || p.startsWith(QStringLiteral("/sys/"))
                                || p.startsWith(QStringLiteral("/run/"))) {
                                continue;
                            }
                            candidateAbsPaths.append(p);
                        }
                        if (!candidateAbsPaths.isEmpty()) {
                            bool anyExists = false;
                            for (const QString &p : candidateAbsPaths) {
                                if (QFileInfo::exists(p)) {
                                    anyExists = true;
                                    break;
                                }
                            }
                            if (!anyExists) {
                                missingTarget = candidateAbsPaths.first();
                            }
                        }
                    } else if (!isSafeHelperCommand(cmdBase)) {
                        if (!executableExists(cmd, env, usingOverrideEnv)) {
                            missingTarget = cmd;
                        }
                    }
                }
            }

            if (missingTarget.isEmpty()) {
                continue;
            }

            OrphanItem item;
            item.path = absPath;
            item.appHint = dli.name.isEmpty() ? fi.completeBaseName() : dli.name;
            item.category = ld.category;
            item.isFlatpak = missingFlatpak;
            item.isBrokenLauncher = true;
            item.isDirectory = false;
            if (missingFlatpak) {
                item.reason = ld.isAutostart
                    ? QCoreApplication::translate(
                          "OrphanScanner",
                          "Broken autostart entry referencing uninstalled Flatpak '%1'")
                          .arg(missingTarget)
                    : QCoreApplication::translate(
                          "OrphanScanner",
                          "Broken user launcher referencing uninstalled Flatpak '%1'")
                          .arg(missingTarget);
            } else {
                item.reason = ld.isAutostart
                    ? QCoreApplication::translate(
                          "OrphanScanner",
                          "Broken autostart entry pointing to missing executable '%1'")
                          .arg(missingTarget)
                    : QCoreApplication::translate(
                          "OrphanScanner",
                          "Broken user launcher pointing to missing executable '%1'")
                          .arg(missingTarget);
            }
            const auto insp = LiveStorageAnalyzer::inspectPath(absPath, ld.category);
            item.note = insp.summary;
            addOrphan(std::move(item));
        }
    }

    std::sort(orphans.begin(), orphans.end(), [](const OrphanItem &a, const OrphanItem &b) {
        if (a.isBrowserIntegrationStub != b.isBrowserIntegrationStub) {
            return !a.isBrowserIntegrationStub; // Real orphans first, browser stubs at bottom
        }
        if (a.isBrokenLauncher != b.isBrokenLauncher) {
            return a.isBrokenLauncher;
        }
        if (a.isBrokenSymlink != b.isBrokenSymlink) {
            return a.isBrokenSymlink;
        }
        if (a.isFlatpak != b.isFlatpak) {
            return a.isFlatpak;
        }
        return QString::compare(a.path, b.path, Qt::CaseInsensitive) < 0;
    });

    return orphans;
}
