#include "processmonitor.h"

#include <QByteArray>
#include <QByteArrayView>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QSet>
#include <QStandardPaths>

#include <cerrno>
#include <csignal>
#include <cstring>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace
{
bool isCriticalSessionBinary(const QString &name)
{
    static const QSet<QString> critical = {
        QStringLiteral("plasmashell"),
        QStringLiteral("kwin_wayland"),
        QStringLiteral("kwin_x11"),
        QStringLiteral("kded6"),
        QStringLiteral("startplasma-wayland"),
        QStringLiteral("dbus-daemon"),
        QStringLiteral("dbus-run-session"),
        QStringLiteral("pipewire"),
        QStringLiteral("pipewire-pulse"),
        QStringLiteral("wireplumber"),
        QStringLiteral("xwayland"),
        QStringLiteral("xdg-desktop-portal"),
        QStringLiteral("xdg-desktop-portal-kde"),
        QStringLiteral("nexoid"),
    };
    return critical.contains(name.toLower());
}
} // namespace

void ProcessMonitor::refresh(bool scanAppImageEnv, bool queryFlatpak)
{
    m_userProcs.clear();
    m_flatpakPids.clear();
    m_exeToPids.clear();
    m_commToPids.clear();

    const uid_t myUid = ::getuid();
    const qint64 selfPid = static_cast<qint64>(::getpid());

    // 1. Query running Flatpaks cleanly (single fast call, optional when caller knows none exist).
    if (queryFlatpak) {
        const QString flatpakBin = QStandardPaths::findExecutable(QStringLiteral("flatpak"));
        if (!flatpakBin.isEmpty()) {
            QProcess proc;
            proc.start(flatpakBin, {QStringLiteral("ps"), QStringLiteral("--columns=application,pid")});
            if (!proc.waitForFinished(1500)) {
                proc.kill();
                proc.waitForFinished(500);
            } else if (proc.exitStatus() == QProcess::NormalExit && proc.exitCode() == 0) {
                const QString output = QString::fromUtf8(proc.readAllStandardOutput());
                const QStringList lines = output.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
                for (const QString &line : lines) {
                    const QStringList cols = line.trimmed().split(QLatin1Char('\t'), Qt::SkipEmptyParts);
                    if (cols.size() >= 2) {
                        bool ok = false;
                        const qint64 pid = cols.at(1).trimmed().toLongLong(&ok);
                        if (ok && pid > 1) {
                            m_flatpakPids[cols.at(0).trimmed()].append(pid);
                        }
                    }
                }
            }
        }
    }

    // 2. Scan /proc for current user's processes.
    QDir procDir(QStringLiteral("/proc"));
    const QStringList entries = procDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot);
    m_userProcs.reserve(128);
    for (const QString &name : entries) {
        bool ok = false;
        const qint64 pid = name.toLongLong(&ok);
        if (!ok || pid <= 1 || pid == selfPid) {
            continue;
        }

        const QString pidPath = QStringLiteral("/proc/") + name;
        struct stat st {};
        if (::stat(QFile::encodeName(pidPath).constData(), &st) != 0 || st.st_uid != myUid) {
            continue;
        }

        ProcEntry entry;
        entry.pid = pid;

        QFile commFile(pidPath + QStringLiteral("/comm"));
        if (commFile.open(QIODevice::ReadOnly)) {
            entry.commLower = QString::fromUtf8(commFile.readAll()).trimmed().toLower();
        }

        const QFileInfo exeLink(pidPath + QStringLiteral("/exe"));
        if (exeLink.isSymLink()) {
            QString target = exeLink.symLinkTarget();
            if (target.endsWith(QStringLiteral(" (deleted)"))) {
                target.chop(10);
            }
            entry.exePathClean = QDir::cleanPath(target);
            entry.exeBaseLower = QFileInfo(target).fileName().toLower();
        }

        if (scanAppImageEnv) {
            QFile cmdFile(pidPath + QStringLiteral("/cmdline"));
            if (cmdFile.open(QIODevice::ReadOnly)) {
                QByteArray rawCmd = cmdFile.read(4096);
                rawCmd.replace('\0', ' ');
                entry.cmdline = QString::fromUtf8(rawCmd).trimmed();
            }

            QFile envFile(pidPath + QStringLiteral("/environ"));
            if (envFile.open(QIODevice::ReadOnly)) {
                const QByteArray rawEnv = envFile.read(65536);
                constexpr QByteArrayView kAppImageKey("APPIMAGE=");
                qsizetype pos = 0;
                while ((pos = rawEnv.indexOf(kAppImageKey, pos)) != -1) {
                    if (pos == 0 || rawEnv.at(pos - 1) == '\0') {
                        const qsizetype valStart = pos + kAppImageKey.size();
                        const qsizetype valEnd = rawEnv.indexOf('\0', valStart);
                        const qsizetype len = (valEnd < 0) ? (rawEnv.size() - valStart) : (valEnd - valStart);
                        entry.appImageEnv = QDir::cleanPath(QString::fromUtf8(rawEnv.constData() + valStart, len));
                        break;
                    }
                    pos += kAppImageKey.size();
                }
            }
        }

        if (!entry.commLower.isEmpty() || !entry.exeBaseLower.isEmpty() || !entry.appImageEnv.isEmpty()) {
            if (!entry.exeBaseLower.isEmpty()) {
                m_exeToPids[entry.exeBaseLower].append(entry.pid);
            }
            if (!entry.commLower.isEmpty()) {
                m_commToPids[entry.commLower].append(entry.pid);
            }
            m_userProcs.append(std::move(entry));
        }
    }
}

QSet<QString> ProcessMonitor::runningProcessNames() const
{
    QSet<QString> names;
    names.reserve(m_userProcs.size() * 2);
    for (const ProcEntry &proc : m_userProcs) {
        if (!proc.commLower.isEmpty()) {
            names.insert(proc.commLower);
        }
        if (!proc.exeBaseLower.isEmpty()) {
            names.insert(proc.exeBaseLower);
        }
    }
    return names;
}

ProcessMonitor::RunningStatus ProcessMonitor::statusForApp(const DesktopAppInfo &app) const
{
    RunningStatus status;

    if (app.origin == AppOrigin::Flatpak && !app.flatpakId.isEmpty()) {
        const auto it = m_flatpakPids.constFind(app.flatpakId);
        if (it != m_flatpakPids.constEnd() && !it.value().isEmpty()) {
            status.running = true;
            status.pids = it.value();
        }
        return status;
    }

    if (app.origin == AppOrigin::AppImage && !app.appImagePath.isEmpty()) {
        const QString targetAppImg = QDir::cleanPath(app.appImagePath);
        const QString targetLauncher = !app.appImageRootDir.isEmpty()
            ? QDir::cleanPath(app.appImageRootDir + QStringLiteral("/launch.sh"))
            : QString();
        for (const ProcEntry &proc : m_userProcs) {
            const bool matchEnv = !proc.appImageEnv.isEmpty() && proc.appImageEnv == targetAppImg;
            const bool matchExe = !proc.exePathClean.isEmpty() && proc.exePathClean == targetAppImg;
            bool matchCmd = false;
            if (!proc.cmdline.isEmpty()) {
                const QStringList argv = proc.cmdline.split(QLatin1Char(' '), Qt::SkipEmptyParts);
                const QString arg0 = argv.isEmpty() ? QString() : QDir::cleanPath(argv.at(0));
                const QString arg1 = argv.size() > 1 ? QDir::cleanPath(argv.at(1)) : QString();
                matchCmd = (arg0 == targetAppImg)
                    || (!targetLauncher.isEmpty() && (arg0 == targetLauncher || arg1 == targetLauncher));
            }
            if (matchEnv || matchExe || matchCmd) {
                status.pids.append(proc.pid);
            }
        }
        status.running = !status.pids.isEmpty();
        return status;
    }

    const QString binLow = app.binaryName.toLower();
    if (binLow.isEmpty() || isCriticalSessionBinary(binLow)) {
        return status;
    }

    // O(1) lookup via pre-indexed exe/comm maps (Linux comm is truncated to 15 bytes).
    if (const auto it = m_exeToPids.constFind(binLow); it != m_exeToPids.constEnd()) {
        status.pids = it.value();
    }
    if (binLow.size() <= 15) {
        if (const auto it = m_commToPids.constFind(binLow); it != m_commToPids.constEnd()) {
            for (qint64 pid : it.value()) {
                if (!status.pids.contains(pid)) {
                    status.pids.append(pid);
                }
            }
        }
    }

    status.running = !status.pids.isEmpty();
    return status;
}

bool ProcessMonitor::closeApplication(const DesktopAppInfo &app,
                                      const QVector<qint64> &pids,
                                      QString *errorMessage)
{
    if (app.origin == AppOrigin::Flatpak && !app.flatpakId.isEmpty()) {
        const QString flatpakBin = QStandardPaths::findExecutable(QStringLiteral("flatpak"));
        if (flatpakBin.isEmpty()) {
            if (errorMessage) {
                *errorMessage = QStringLiteral("flatpak executable not found.");
            }
            return false;
        }
        QProcess proc;
        proc.start(flatpakBin, {QStringLiteral("kill"), app.flatpakId});
        if (!proc.waitForFinished(5000)) {
            proc.kill();
            proc.waitForFinished(500);
            if (errorMessage) {
                *errorMessage = QStringLiteral("Timed out stopping Flatpak %1.").arg(app.flatpakId);
            }
            return false;
        }
        if (proc.exitStatus() != QProcess::NormalExit || proc.exitCode() != 0) {
            if (errorMessage) {
                const QString err = QString::fromUtf8(proc.readAllStandardError()).trimmed();
                *errorMessage = err.isEmpty()
                    ? QStringLiteral("Failed to stop Flatpak %1.").arg(app.flatpakId)
                    : err;
            }
            return false;
        }
        return true;
    }

    if (isCriticalSessionBinary(app.binaryName)) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Refusing to terminate protected desktop process %1.").arg(app.binaryName);
        }
        return false;
    }

    const qint64 selfPid = static_cast<qint64>(::getpid());
    const uid_t myUid = ::getuid();
    int sent = 0;
    QString lastErr;

    for (qint64 pid : pids) {
        if (pid <= 1 || pid == selfPid) {
            continue;
        }
        const QString pidPath = QStringLiteral("/proc/%1").arg(pid);
        struct stat st {};
        if (::stat(QFile::encodeName(pidPath).constData(), &st) != 0 || st.st_uid != myUid) {
            continue;
        }
        // Re-verify live /proc/<pid>/comm right before kill to protect against PID reuse of session binaries
        QFile commFile(pidPath + QStringLiteral("/comm"));
        if (commFile.open(QIODevice::ReadOnly)) {
            const QString liveComm = QString::fromUtf8(commFile.readAll()).trimmed().toLower();
            if (isCriticalSessionBinary(liveComm)) {
                continue;
            }
        }
        if (::kill(static_cast<pid_t>(pid), SIGTERM) == 0) {
            ++sent;
        } else if (errno != ESRCH) {
            lastErr = QString::fromLocal8Bit(std::strerror(errno));
        }
    }

    if (sent == 0 && !lastErr.isEmpty()) {
        if (errorMessage) {
            *errorMessage = lastErr;
        }
        return false;
    }
    return true;
}
